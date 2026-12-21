//! Final-witness rules. Port of `extract/layers/final_witness.py`
//! (36 measures, in FINAL_WITNESS_LAYERS order; golden-checked
//! differentially against the Python rules on identical results,
//! owncode map, pseudo-dynamic detail and module bytes).
//!
//! These run after the pseudo-dynamic pass, reading only the filed
//! records and this image's own analyses. No evidence file, no
//! name/module hardcoding, never a demotion.

use crate::arm::{base_mnemonic, disasm_arm};
use crate::dispatch::OwncodeMap;
use crate::model::{parse_prototype, Json, Results};
use crate::opstr::format_operands;
use crate::owncode::{dest_regs, parse_imm, read_regs};
use crate::pdata::parse_pdata;
use crate::scan::{scan_function_owncode, OwnCode};
use crate::trap::Mod;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const BLOCK_SUBSTRINGS: [&str; 8] = [
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "forwarder:",
];

/// One call site as the analyses record it (subset the
/// final-witness rules read).
#[derive(Debug, Clone, Default)]
pub struct CallSite {
    pub caller: String,
    pub target_dll: String,
    pub target_key: String,
    pub argc: Option<i64>,
    pub arg_strong: Vec<(String, Json)>,
    pub arg_consts: Vec<(String, Json)>,
    pub arg_types: Vec<(String, Json)>,
    /// '%'-containing string literals by argument position
    /// (format-string evidence, P09; see callsites).
    pub arg_format_literals:
        std::collections::BTreeMap<i64, crate::callsites::FormatLiteral>,
    pub caller_rva: Option<i64>,
    /// target_key with Ordinal_N resolved through the export
    /// tables (format-variadic layer; other rules keep using
    /// the unresolved key and their own resolution).
    pub target_key_resolved: String,
}

/// Inputs beyond results that the measures declare.
pub struct FwInputs<'a> {
    pub owncode: &'a OwncodeMap,
    pub callsites: &'a [CallSite],
    pub pseudo_detail: &'a [Json],
    /// module_lower -> export -> ghidra row (JSON object).
    pub ghidra_argc: Option<&'a HashMap<String, HashMap<String, Json>>>,
    pub mods: &'a [Mod],
    pub ce_version: Option<(i64, i64)>,
    /// Leave-one-source-out mask (crate::loso).  Masking
    /// `owncode` disables body re-scans from module bytes;
    /// rule-level gating happens in the caller via
    /// `crate::loso::fw_rule_masked`.
    pub loso_mask: &'a crate::loso::Mask,
}

pub type RuleOut = (Vec<Json>, Vec<Json>, Json);

pub(crate) fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub(crate) fn stats() -> Json {
    obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(0)),
        ("held", Json::int(0)),
        ("by_mechanism", Json::Obj(Vec::new())),
        ("source", Json::str("internal-derivation")),
    ])
}

pub(crate) fn finish_stats(
    mut stats: Json,
    changes: &[Json],
    held: &[Json],
) -> Json {
    if let Json::Obj(fields) = &mut stats {
        for (k, v) in fields.iter_mut() {
            if k == "changes" {
                *v = Json::int(changes.len() as i64);
            }
            if k == "held" {
                *v = Json::int(held.len() as i64);
            }
        }
    }
    stats
}

pub(crate) fn bump_mechanism(stats: &mut Json, mechanism: &str) {
    if let Json::Obj(fields) = stats {
        if let Some((_, Json::Obj(mechs))) =
            fields.iter_mut().find(|(k, _)| k == "by_mechanism")
        {
            match mechs.iter_mut().find(|(k, _)| k == mechanism) {
                Some((_, Json::Num(n))) => {
                    *n = (n.parse::<i64>().unwrap_or(0) + 1).to_string();
                }
                _ => mechs.push((mechanism.to_string(), Json::int(1))),
            }
        }
    }
}

/// Max N over evidence tags matching `^prefix(\d+)suffix$`.
pub(crate) fn tag_n(evidence: &[String], prefix: &str, suffix: &str) -> i64 {
    let mut best = 0i64;
    for t in evidence {
        if let Some(rest) = t.strip_prefix(prefix) {
            if let Some(num) = rest.strip_suffix(suffix) {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    best = best.max(num.parse::<i64>().unwrap_or(0));
                }
            }
        }
    }
    best
}

pub(crate) fn filed_argc_of(entry: &crate::model::Entry) -> Option<i64> {
    parse_prototype(entry.prototype().unwrap_or("").trim_end_matches(';'))
        .2
        .map(|v| v as i64)
}

pub(crate) fn blocked(evidence: &[String], exclude: Option<&str>) -> bool {
    evidence.iter().any(|t| {
        BLOCK_SUBSTRINGS
            .iter()
            .filter(|b| Some(**b) != exclude)
            .any(|b| t.contains(b))
    })
}

/// Stream-interface verbs (Cancel deliberately absent).
pub const STREAM_DRIVER_VERBS: [&str; 12] = [
    "Init", "Deinit", "PreDeinit", "Open", "Close", "PreClose", "Read", "Write", "Seek",
    "IOControl", "PowerUp", "PowerDown",
];

pub fn stream_entry_verb(export_name: &str) -> Option<&'static str> {
    STREAM_DRIVER_VERBS
        .iter()
        .find(|verb| {
            export_name == **verb || export_name.ends_with(&format!("_{verb}"))
        })
        .copied()
}

pub fn stream_driver_argc(verb: &str) -> Option<i64> {
    Some(match verb {
        "Deinit" | "PreDeinit" | "Close" | "PreClose" | "PowerUp" | "PowerDown" => 1,
        "Open" | "Read" | "Write" | "Seek" => 3,
        "IOControl" => 7,
        _ => return None,
    })
}

pub fn driver_init_argc(ce_version: Option<(i64, i64)>) -> Option<i64> {
    let (major, _) = ce_version?;
    Some(if major < 5 { 1 } else { 2 })
}

pub fn stream_driver_family_prefix(export_name: &str, verb: &str) -> String {
    if export_name == verb {
        String::new()
    } else {
        export_name[..export_name.len() - verb.len() - 1].to_string()
    }
}

/// Export name with a language-variant suffix stripped.
pub fn norm_contract_name(key: &str) -> &str {
    for suffix in ["_CHI", "_ENG", "_JPN"] {
        if let Some(stripped) = key.strip_suffix(suffix) {
            return stripped;
        }
    }
    key
}

pub(crate) fn rename_prototype(proto: &str, old_key: &str, new_key: &str) -> Option<String> {
    if old_key == new_key {
        return Some(proto.to_string());
    }
    let idx = proto.find(&format!("{old_key}("))?;
    Some(format!(
        "{}{}{}",
        &proto[..idx],
        new_key,
        &proto[idx + old_key.len()..]
    ))
}

/// {(target_dll_lower, target_key): [(caller_module, site)]}
/// with the ordinal remap through the target module's exports.
pub(crate) fn sites_by_target<'a>(
    inputs: &FwInputs<'a>,
) -> HashMap<(String, String), Vec<(String, &'a CallSite)>> {
    let mut by_dll_ord: HashMap<(String, u32), String> = HashMap::new();
    for m in inputs.mods {
        for e in &m.pe.exports {
            by_dll_ord.insert(
                (m.name.to_lowercase(), e.ordinal),
                e.name.clone().unwrap_or_else(|| format!("Ordinal_{}", e.ordinal)),
            );
        }
    }
    let mut out: HashMap<(String, String), Vec<(String, &CallSite)>> = HashMap::new();
    for cs in inputs.callsites {
        let dll = cs.target_dll.to_lowercase();
        let mut key = cs.target_key.clone();
        if dll.is_empty() || key.is_empty() {
            continue;
        }
        if let Some(rest) = key.strip_prefix("Ordinal_") {
            if let Ok(ordinal) = rest.parse::<u32>() {
                if let Some(name) = by_dll_ord.get(&(dll.clone(), ordinal)) {
                    key = name.clone();
                }
            }
        }
        out.entry((dll, key))
            .or_default()
            .push((cs.caller.to_lowercase(), cs));
    }
    out
}

pub(crate) fn sorted_modules(results: &Results) -> Vec<String> {
    let mut names: Vec<String> = results.modules.iter().map(|(n, _)| n.clone()).collect();
    names.sort();
    names
}

pub(crate) fn sorted_keys(results: &Results, module: &str) -> Vec<String> {
    let mut keys: Vec<String> = results
        .modules
        .iter()
        .find(|(n, _)| n == module)
        .map(|(_, entries)| entries.iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

// ---------------------------------------------------------------------------
// D: placeholder-noargc-sealed
// ---------------------------------------------------------------------------

pub const RULE_TAG_D: &str = "layers:final-witness:placeholder-noargc-sealed";

pub fn apply_placeholder_noargc_sealed(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    let mut positive_argc_names: HashSet<String> = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.usable() {
                if let Some(argc) = filed_argc_of(entry) {
                    if argc != 0 {
                        positive_argc_names.insert(key.clone());
                    }
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().unwrap_or("").to_string(),
                    entry.evidence(),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if export_kind.as_deref() == Some("data") {
                continue;
            }
            if proto != format!("void *{key}(void);") {
                continue;
            }
            let n_noargc = tag_n(&evidence, "callsites:", "-noargc");
            if n_noargc < 2 {
                continue;
            }
            if blocked(&evidence, None) {
                continue;
            }
            if stream_entry_verb(&key).is_some() {
                continue;
            }
            if positive_argc_names.contains(&key) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-noargc-sealed")),
                    ("reason", Json::str("twin-argc-positive")),
                    ("sites", Json::int(n_noargc)),
                ]));
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let sealed = evidence.iter().any(|t| t == "r6:p6:sealed-zero")
                || own.map(|o| o.sealed_zero).unwrap_or(false);
            let real_body = own
                .map(|o| {
                    !o.is_stub
                        && !o.is_tailcall_alias
                        && o.wrapper_shape == "none"
                        && o.rbw_regs.is_empty()
                        && o.n_insns > 0
                })
                .unwrap_or(false);
            if !sealed && !real_body {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-noargc-sealed")),
                    ("reason", Json::str("body-witness-missing")),
                    ("sites", Json::int(n_noargc)),
                ]));
                continue;
            }
            let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            let mut ev = evidence;
            if !ev.iter().any(|t| t == RULE_TAG_D) {
                ev.push(RULE_TAG_D.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("placeholder-noargc-sealed")),
                ("old_prototype", Json::str(&proto)),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(RULE_TAG_D)])),
                ("sites", Json::int(n_noargc)),
                (
                    "body_witness",
                    Json::str(if sealed { "sealed-zero" } else { "rbw-empty" }),
                ),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "placeholder-noargc-sealed");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// E: stream-family-corroboration
// ---------------------------------------------------------------------------

pub const RULE_TAG_E: &str = "layers:final-witness:stream-family-corroboration";

pub fn apply_stream_family_corroboration(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    let contract_argc = |verb: &str| -> Option<i64> {
        if verb == "Init" {
            driver_init_argc(inputs.ce_version)
        } else {
            stream_driver_argc(verb)
        }
    };
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        // Families in first-appearance order; prefixes sorted.
        let mut fams: Vec<(String, Vec<(String, &'static str)>)> = Vec::new();
        if let Some((_, entries)) = results.modules.iter().find(|(n, _)| n == &module) {
            for (key, _) in entries {
                if let Some(verb) = stream_entry_verb(key) {
                    let prefix = stream_driver_family_prefix(key, verb);
                    match fams.iter_mut().find(|(p, _)| p == &prefix) {
                        Some((_, members)) => members.push((key.clone(), verb)),
                        None => fams.push((prefix, vec![(key.clone(), verb)])),
                    }
                }
            }
        }
        fams.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, members) in fams {
            let (mut match_n, mut over) = (0i64, 0i64);
            for (key, verb) in &members {
                let entry = results.entry(&module, key).unwrap();
                if !entry.usable() {
                    continue;
                }
                let (want, got) = (contract_argc(verb), filed_argc_of(entry));
                if let (Some(want), Some(got)) = (want, got) {
                    if got == want {
                        match_n += 1;
                    } else if got > want {
                        over += 1;
                    }
                }
            }
            let mut sorted_members = members.clone();
            sorted_members.sort();
            for (key, verb) in sorted_members {
                let (confidence, export_kind, evidence, proto, filed) = {
                    let entry = results.entry(&module, &key).unwrap();
                    (
                        entry.confidence().map(|s| s.to_string()),
                        entry.get_str("export_kind").map(|s| s.to_string()),
                        entry.evidence(),
                        entry.prototype().map(|s| s.to_string()),
                        filed_argc_of(entry),
                    )
                };
                if confidence.as_deref() != Some("low") {
                    continue;
                }
                if export_kind.as_deref() == Some("data") {
                    continue;
                }
                if !evidence
                    .iter()
                    .any(|t| t == &format!("ce:stream-driver-{verb}"))
                {
                    continue;
                }
                let want = contract_argc(verb);
                if want.is_none() || filed != want {
                    continue;
                }
                if match_n < 3 || over != 0 {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("stream-family-corroboration")),
                        (
                            "reason",
                            Json::str(if over != 0 {
                                "family-overcount"
                            } else {
                                "family-match-below-3"
                            }),
                        ),
                        ("family_match", Json::int(match_n)),
                        ("family_over", Json::int(over)),
                    ]));
                    continue;
                }
                let mut ev = evidence;
                if !ev.iter().any(|t| t == RULE_TAG_E) {
                    ev.push(RULE_TAG_E.into());
                }
                changes.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("stream-family-corroboration")),
                    (
                        "old_prototype",
                        proto.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        proto.map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("old_tier", Json::str("low")),
                    ("new_tier", Json::str("medium")),
                    ("tags_added", Json::Arr(vec![Json::str(RULE_TAG_E)])),
                    ("verb", Json::str(verb)),
                    ("family_match", Json::int(match_n)),
                    ("family_over", Json::int(over)),
                ]));
                let entry = results.entry_mut(&module, &key).unwrap();
                entry.set("sig_confidence", Json::str("medium"));
                entry.set_evidence(ev);
                bump_mechanism(&mut stats, "stream-family-corroboration");
            }
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// F: twin / tailcall-target transfer
// ---------------------------------------------------------------------------

pub const RULE_TAG_F_TWIN: &str = "layers:final-witness:twin-late-transfer";
pub const RULE_TAG_F_TAIL: &str = "layers:final-witness:tailcall-target-transfer";

pub fn apply_twin_tailcall_transfer(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    let by_lower = results.by_lower();
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        let twin_mod = by_lower
            .get(&match mlow.strip_prefix("k.") {
                Some(rest) => rest.to_string(),
                None => format!("k.{mlow}"),
            })
            .cloned();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, own_argc) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if export_kind.as_deref() == Some("data") {
                continue;
            }
            if blocked(&evidence, None) {
                continue;
            }
            let placeholder = proto.as_deref() == Some(&format!("void *{key}(void);"));
            // F1 twin.
            let twin_facts = twin_mod.as_ref().and_then(|tm| {
                results.entry(tm, &key).map(|t| {
                    (
                        t.usable(),
                        filed_argc_of(t),
                        t.prototype().map(|s| s.to_string()),
                    )
                })
            });
            if let Some((true, twin_argc, twin_proto)) = twin_facts {
                if placeholder || own_argc == twin_argc {
                    adopt_transfer(
                        results,
                        &module,
                        &key,
                        "twin-late-transfer",
                        RULE_TAG_F_TWIN,
                        twin_proto,
                        format!("{}:{key}", twin_mod.as_deref().unwrap_or("")),
                        &mut changes,
                        &mut stats,
                    );
                    continue;
                }
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("twin-late-transfer")),
                    ("reason", Json::str("filed-argc-contradicts-twin")),
                    (
                        "filed_argc",
                        own_argc.map(Json::int).unwrap_or(Json::Null),
                    ),
                    (
                        "twin_argc",
                        twin_argc.map(Json::int).unwrap_or(Json::Null),
                    ),
                ]));
                continue;
            }
            // F2 tailcall target. alias_target_key is an
            // analyze_module post-field; the scan-level OwnCode
            // carries alias_target_va only, so this arm fires
            // only when the caller supplies it (see FwInputs
            // owncode provenance note in the README).
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let is_alias = own
                .map(|o| o.is_tailcall_alias || o.wrapper_shape == "tailcall-alias")
                .unwrap_or(false)
                || evidence.iter().any(|t| t == "owncode:tailcall-alias");
            if !is_alias {
                continue;
            }
            let tgt_key = own.and_then(|o| o.alias_target_key.clone());
            let tgt_facts = tgt_key.as_ref().and_then(|tk| {
                results.entry(&module, tk).map(|t| {
                    (
                        t.usable(),
                        filed_argc_of(t),
                        t.prototype().map(|s| s.to_string()),
                    )
                })
            });
            if tgt_facts.is_none() || tgt_key.as_deref() == Some(key.as_str()) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("tailcall-target-transfer")),
                    ("reason", Json::str("target-not-an-export")),
                    (
                        "target",
                        tgt_key.map(Json::Str).unwrap_or(Json::Null),
                    ),
                ]));
                continue;
            }
            let (tgt_usable, tgt_argc, tgt_proto) = tgt_facts.unwrap();
            let tgt_key = tgt_key.unwrap();
            if !tgt_usable {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("tailcall-target-transfer")),
                    ("reason", Json::str("target-not-usable")),
                    ("target", Json::str(&tgt_key)),
                ]));
                continue;
            }
            if !placeholder && own_argc != tgt_argc {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("tailcall-target-transfer")),
                    ("reason", Json::str("filed-argc-contradicts-target")),
                    (
                        "filed_argc",
                        own_argc.map(Json::int).unwrap_or(Json::Null),
                    ),
                    (
                        "target_argc",
                        tgt_argc.map(Json::int).unwrap_or(Json::Null),
                    ),
                ]));
                continue;
            }
            let donor = match rename_prototype(
                tgt_proto.as_deref().unwrap_or(""),
                &tgt_key,
                &key,
            ) {
                Some(d) => d,
                None => continue,
            };
            adopt_transfer(
                results,
                &module,
                &key,
                "tailcall-target-transfer",
                RULE_TAG_F_TAIL,
                Some(donor),
                format!("{module}:{tgt_key}"),
                &mut changes,
                &mut stats,
            );
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

#[allow(clippy::too_many_arguments)]
fn adopt_transfer(
    results: &mut Results,
    module: &str,
    key: &str,
    mechanism: &str,
    tag: &str,
    donor_proto: Option<String>,
    donor_desc: String,
    changes: &mut Vec<Json>,
    stats: &mut Json,
) {
    let entry = results.entry_mut(module, key).unwrap();
    let mut ev = entry.evidence();
    if !ev.iter().any(|t| t == tag) {
        ev.push(tag.into());
    }
    changes.push(obj(vec![
        ("module", Json::str(module)),
        ("export", Json::str(key)),
        ("mechanism", Json::str(mechanism)),
        (
            "old_prototype",
            entry.prototype().map(|s| Json::Str(s.to_string())).unwrap_or(Json::Null),
        ),
        (
            "new_prototype",
            donor_proto.clone().map(Json::Str).unwrap_or(Json::Null),
        ),
        (
            "old_tier",
            entry.confidence().map(|s| Json::Str(s.to_string())).unwrap_or(Json::Null),
        ),
        ("new_tier", Json::str("medium")),
        ("tags_added", Json::Arr(vec![Json::str(tag)])),
        ("donor", Json::Str(donor_desc)),
    ]));
    entry.set(
        "prototype",
        donor_proto.map(Json::Str).unwrap_or(Json::Null),
    );
    entry.set("sig_confidence", Json::str("medium"));
    entry.set("sig_source", Json::str("inferred"));
    entry.set_evidence(ev);
    bump_mechanism(stats, mechanism);
}

// ---------------------------------------------------------------------------
// I: same-name donor transfer
// ---------------------------------------------------------------------------

pub const RULE_TAG_I: &str = "layers:final-witness:same-name-donor";

pub fn apply_same_name_donor_transfer(results: &mut Results, _inputs: &FwInputs) -> RuleOut {
    struct Donor {
        module: String,
        key: String,
        argc: i64,
        proto: String,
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
            if key.starts_with("Ordinal_") {
                continue;
            }
            let proto = entry.prototype().unwrap_or("");
            if proto == format!("void *{key}(void);") || proto.contains("...") {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                donors
                    .entry(norm_contract_name(key).to_string())
                    .or_default()
                    .push(Donor {
                        module: module.clone(),
                        key: key.clone(),
                        argc,
                        proto: proto.to_string(),
                    });
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, own_argc) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if export_kind.as_deref() == Some("data") || key.starts_with("Ordinal_") {
                continue;
            }
            let norm = norm_contract_name(&key).to_string();
            let pool: Vec<&Donor> = donors
                .get(&norm)
                .map(|v| v.as_slice())
                .unwrap_or(&[])
                .iter()
                .filter(|d| d.module != module)
                .collect();
            if pool.is_empty() {
                continue;
            }
            let argcs: HashSet<i64> = pool.iter().map(|d| d.argc).collect();
            if argcs.len() != 1 {
                let mut sorted: Vec<i64> = argcs.into_iter().collect();
                sorted.sort();
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("same-name-donor")),
                    ("reason", Json::str("donors-disagree")),
                    ("donors", Json::int(pool.len() as i64)),
                    (
                        "donor_argcs",
                        Json::Arr(sorted.iter().map(|a| Json::int(*a)).collect()),
                    ),
                ]));
                continue;
            }
            let donor_argc = pool[0].argc;
            let twin_donor = pool.len() == 1
                && pool[0]
                    .module
                    .to_lowercase()
                    .strip_prefix("k.")
                    .unwrap_or(&pool[0].module.to_lowercase())
                    == module
                        .to_lowercase()
                        .strip_prefix("k.")
                        .unwrap_or(&module.to_lowercase());
            if pool.len() < 2 && norm.len() < 10 && !twin_donor {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("same-name-donor")),
                    ("reason", Json::str("single-generic-donor")),
                    ("donors", Json::int(pool.len() as i64)),
                ]));
                continue;
            }
            if blocked(&evidence, Some("forwarder:")) {
                continue;
            }
            let placeholder = proto.as_deref() == Some(&format!("void *{key}(void);"));
            if !placeholder && own_argc != Some(donor_argc) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("same-name-donor")),
                    ("reason", Json::str("filed-argc-contradicts-donor")),
                    (
                        "filed_argc",
                        own_argc.map(Json::int).unwrap_or(Json::Null),
                    ),
                    ("donor_argc", Json::int(donor_argc)),
                    ("donors", Json::int(pool.len() as i64)),
                ]));
                continue;
            }
            let prologue = tag_n(&evidence, "owncode:prologue-", "args");
            if prologue > donor_argc {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("same-name-donor")),
                    ("reason", Json::str("body-reads-beyond-donor")),
                    ("prologue_argc", Json::int(prologue)),
                    ("donor_argc", Json::int(donor_argc)),
                    ("donors", Json::int(pool.len() as i64)),
                ]));
                continue;
            }
            let new_proto = if placeholder {
                // Majority donor prototype (Counter.most_common:
                // count desc, first-seen order on ties).
                let mut counts: Vec<(String, i64)> = Vec::new();
                for d in &pool {
                    if let Some(renamed) = rename_prototype(&d.proto, &d.key, &key) {
                        match counts.iter_mut().find(|(p, _)| p == &renamed) {
                            Some((_, n)) => *n += 1,
                            None => counts.push((renamed, 1)),
                        }
                    }
                }
                if counts.is_empty() {
                    continue;
                }
                let (best, best_n) = counts
                    .iter()
                    .max_by_key(|(_, n)| *n)
                    .map(|(p, n)| (p.clone(), *n))
                    .unwrap();
                // max_by_key returns the last maximum; Counter
                // keeps first-seen. Recompute first-seen best.
                let (best, best_n) = counts
                    .iter()
                    .fold((best, best_n), |(bp, bn), (p, n)| {
                        if *n > bn {
                            (p.clone(), *n)
                        } else {
                            (bp, bn)
                        }
                    });
                let _ = best_n;
                let best_n = counts.iter().map(|(_, n)| *n).max().unwrap_or(0);
                if best_n * 2 <= pool.len() as i64 && counts.len() > 1 {
                    let mut rets: Vec<(Option<String>, i64)> = Vec::new();
                    for d in &pool {
                        let ret = parse_prototype(d.proto.trim_end_matches(';')).0;
                        match rets.iter_mut().find(|(r, _)| r == &ret) {
                            Some((_, n)) => *n += 1,
                            None => rets.push((ret, 1)),
                        }
                    }
                    let ret = rets
                        .iter()
                        .fold((None::<String>, 0i64), |(bp, bn), (p, n)| {
                            if *n > bn {
                                (p.clone(), *n)
                            } else {
                                (bp, bn)
                            }
                        })
                        .0
                        .unwrap_or_else(|| "DWORD".into());
                    if donor_argc == 0 {
                        format!("{ret} {key}(void);")
                    } else {
                        let args: Vec<String> =
                            (0..donor_argc).map(|i| format!("DWORD a{i}")).collect();
                        format!("{ret} {key}({});", args.join(", "))
                    }
                } else {
                    // First-seen prototype with the maximal count.
                    counts
                        .iter()
                        .find(|(_, n)| *n == best_n)
                        .map(|(p, _)| p.clone())
                        .unwrap_or(best)
                }
            } else {
                proto.clone().unwrap_or_default()
            };
            let mut ev = evidence;
            if !ev.iter().any(|t| t == RULE_TAG_I) {
                ev.push(RULE_TAG_I.into());
            }
            let mut donor_modules: Vec<String> =
                pool.iter().map(|d| d.module.clone()).collect::<HashSet<_>>().into_iter().collect();
            donor_modules.sort();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("same-name-donor")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(RULE_TAG_I)])),
                ("donors", Json::int(pool.len() as i64)),
                ("donor_argc", Json::int(donor_argc)),
                (
                    "donor_modules",
                    Json::Arr(donor_modules.into_iter().map(Json::Str).collect()),
                ),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "same-name-donor");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// J: sealed-sites-extension
// ---------------------------------------------------------------------------

pub const RULE_TAG_J: &str = "layers:final-witness:sealed-sites-extension";

pub fn apply_sealed_sites_extension(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    let sites_map = sites_by_target(inputs);
    let mut usable_argc_by_name: HashMap<String, HashSet<i64>> = HashMap::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.usable() {
                if let Some(argc) = filed_argc_of(entry) {
                    usable_argc_by_name
                        .entry(norm_contract_name(key).to_string())
                        .or_default()
                        .insert(argc);
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low") {
                continue;
            }
            if export_kind.as_deref() == Some("data") {
                continue;
            }
            if !evidence
                .iter()
                .any(|t| t == "r6:p6:sealed-vs-sites-conflict")
            {
                continue;
            }
            if blocked(&evidence, Some("conflict")) {
                continue;
            }
            if stream_entry_verb(&key).is_some() {
                continue;
            }
            let filed = match filed {
                Some(f) if (1..=8).contains(&f) => f,
                _ => continue,
            };
            let n_agree = tag_n(&evidence, "callsites:", "-agree");
            if n_agree < 6 {
                continue;
            }
            let donor_argcs = usable_argc_by_name
                .get(norm_contract_name(&key))
                .cloned()
                .unwrap_or_default();
            if !donor_argcs.is_empty()
                && donor_argcs != HashSet::from([filed])
            {
                let mut sorted: Vec<i64> = donor_argcs.into_iter().collect();
                sorted.sort();
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("sealed-sites-extension")),
                    ("reason", Json::str("usable-donor-contradicts")),
                    ("filed_argc", Json::int(filed)),
                    (
                        "donor_argcs",
                        Json::Arr(sorted.iter().map(|a| Json::int(*a)).collect()),
                    ),
                    ("sites", Json::int(n_agree)),
                ]));
                continue;
            }
            let sites = sites_map
                .get(&(mlow.clone(), key.clone()))
                .cloned()
                .unwrap_or_default();
            let agreeing: Vec<(String, &CallSite)> =
                sites.into_iter().filter(|(_, s)| s.argc.is_some()).collect();
            let callers: HashSet<&str> = agreeing.iter().map(|(c, _)| c.as_str()).collect();
            let top = (filed - 1).to_string();
            let deliberate = agreeing
                .iter()
                .filter(|(_, s)| {
                    let strong = s
                        .arg_strong
                        .iter()
                        .find(|(k, _)| k == &top)
                        .map(|(_, v)| json_truthy(v))
                        .unwrap_or(false);
                    let consts = s
                        .arg_consts
                        .iter()
                        .find(|(k, _)| k == &top)
                        .map(|(_, v)| json_truthy(v))
                        .unwrap_or(false);
                    strong || consts
                })
                .count();
            let mechanism = if filed >= 5 {
                "sealed-sites-stack"
            } else {
                "sealed-sites-many"
            };
            let mut ev = evidence;
            if !ev.iter().any(|t| t == RULE_TAG_J) {
                ev.push(RULE_TAG_J.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mechanism)),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(RULE_TAG_J)])),
                ("sites", Json::int(n_agree)),
                ("caller_modules", Json::int(callers.len() as i64)),
                ("deliberate_top", Json::int(deliberate as i64)),
                ("agreeing_sites", Json::int(agreeing.len() as i64)),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("sig_confidence", Json::str("medium"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, mechanism);
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub(crate) fn json_truthy(v: &Json) -> bool {
    match v {
        Json::Null | Json::Bool(false) => false,
        Json::Bool(true) => true,
        Json::Arr(a) => !a.is_empty(),
        Json::Str(s) => !s.is_empty(),
        Json::Num(n) => n.parse::<f64>().map(|x| x != 0.0).unwrap_or(false),
        Json::Obj(o) => !o.is_empty(),
    }
}

// ---------------------------------------------------------------------------
// Pseudo-detail helpers + K/Q/S/S2/X/V/M/L
// ---------------------------------------------------------------------------

pub(crate) fn pseudo_map<'a>(
    detail: &'a [Json],
) -> HashMap<(String, String), &'a Json> {
    let mut out = HashMap::new();
    for x in detail {
        if let (Some(m), Some(e)) = (
            x.get("module").and_then(|v| v.as_str()),
            x.get("export").and_then(|v| v.as_str()),
        ) {
            out.insert((m.to_string(), e.to_string()), x);
        }
    }
    out
}

pub(crate) fn obs_ints(obs: &Json, field: &str) -> Vec<i64> {
    match obs.get(field) {
        Some(Json::Arr(items)) => items.iter().filter_map(|v| v.as_i64()).collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn obs_json_arr(obs: &Json, field: &str) -> Json {
    obs.get(field).cloned().unwrap_or(Json::Arr(Vec::new()))
}

pub(crate) fn obs_str(obs: &Json, field: &str) -> Option<String> {
    obs.get(field).and_then(|v| v.as_str()).map(|s| s.to_string())
}

pub(crate) fn exits_json(obs: &Json) -> Json {
    Json::Arr(vec![
        obs.get("exit_a").cloned().unwrap_or(Json::Null),
        obs.get("exit_b").cloned().unwrap_or(Json::Null),
    ])
}

fn promote_low(
    results: &mut Results,
    module: &str,
    key: &str,
    tag: &str,
    mut evidence: Vec<String>,
) {
    if !evidence.iter().any(|t| t == tag) {
        evidence.push(tag.into());
    }
    let entry = results.entry_mut(module, key).unwrap();
    entry.set("sig_confidence", Json::str("medium"));
    entry.set_evidence(evidence);
}

fn pseudo_top_consumption(
    results: &mut Results,
    inputs: &FwInputs,
    min_positions: i64,
    mechanism: &str,
    tag: &str,
) -> RuleOut {
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let filed = match filed {
                Some(f) if f >= 5 => f,
                _ => continue,
            };
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o) if obs_str(o, "verdict").as_deref() == Some("observed") => *o,
                _ => continue,
            };
            if obs.get("filed_argc").and_then(|v| v.as_i64()) != Some(filed) {
                continue;
            }
            let stack = obs_ints(obs, "stack_a");
            let rbw = obs_ints(obs, "rbw_a");
            if !stack.contains(&(filed - 5)) {
                continue;
            }
            let n_pos = rbw.iter().collect::<HashSet<_>>().len()
                + stack.iter().collect::<HashSet<_>>().len();
            if (n_pos as i64) < min_positions {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mechanism)),
                    (
                        "reason",
                        Json::Str(format!("consumed-positions-below-{min_positions}")),
                    ),
                    ("rbw", obs_json_arr(obs, "rbw_a")),
                    ("stack", obs_json_arr(obs, "stack_a")),
                ]));
                continue;
            }
            if obs_str(obs, "exit_a").as_deref() != Some("returned")
                && obs_str(obs, "exit_b").as_deref() != Some("returned")
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mechanism)),
                    ("reason", Json::str("no-returning-variant")),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            if blocked(&evidence, None) {
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mechanism)),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("filed_argc", Json::int(filed)),
                ("rbw", obs_json_arr(obs, "rbw_a")),
                ("stack", obs_json_arr(obs, "stack_a")),
                ("exits", exits_json(obs)),
            ]));
            promote_low(results, &module, &key, tag, evidence);
            bump_mechanism(&mut stats, mechanism);
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_pseudo_top_consumption(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    pseudo_top_consumption(
        results,
        inputs,
        3,
        "pseudo-top-consumption",
        "layers:final-witness:pseudo-top-consumption",
    )
}

pub fn apply_pseudo_top_consumption_2pos(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    pseudo_top_consumption(
        results,
        inputs,
        2,
        "pseudo-top-consumption-2pos",
        "layers:final-witness:pseudo-top-consumption-2pos",
    )
}

fn pseudo_top_both_variants(
    results: &mut Results,
    inputs: &FwInputs,
    verdict: &str,
    exits: (&str, &str),
    min_positions: i64,
    mechanism: &str,
    tag: &str,
) -> RuleOut {
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let filed = match filed {
                Some(f) if f >= 5 => f,
                _ => continue,
            };
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o) if obs_str(o, "verdict").as_deref() == Some(verdict) => *o,
                _ => continue,
            };
            if obs.get("filed_argc").and_then(|v| v.as_i64()) != Some(filed) {
                continue;
            }
            let top = filed - 5;
            let stack_a = obs_ints(obs, "stack_a");
            let stack_b = obs_ints(obs, "stack_b");
            let rbw_a = obs_ints(obs, "rbw_a");
            let rbw_b = obs_ints(obs, "rbw_b");
            if !stack_a.contains(&top) || !stack_b.contains(&top) {
                continue;
            }
            let mut reason: Option<String> = None;
            if stack_a.iter().chain(&stack_b).max().map(|m| *m > top).unwrap_or(false)
                || rbw_a.iter().chain(&rbw_b).max().map(|m| *m > 3).unwrap_or(false)
            {
                reason = Some("beyond-filed-read".into());
            }
            let positions: HashSet<i64> = rbw_a
                .iter()
                .chain(&rbw_b)
                .copied()
                .chain(stack_a.iter().chain(&stack_b).map(|s| 4 + s))
                .collect();
            if reason.is_none() && (positions.len() as i64) < min_positions {
                reason = Some(format!("consumed-positions-below-{min_positions}"));
            }
            if reason.is_none()
                && (obs_str(obs, "exit_a").as_deref(), obs_str(obs, "exit_b").as_deref())
                    != (Some(exits.0), Some(exits.1))
            {
                reason = Some("exit-shape-mismatch".into());
            }
            if reason.is_none() && blocked(&evidence, None) {
                reason = Some("block-tag".into());
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mechanism)),
                    ("reason", Json::Str(reason)),
                    ("rbw_a", obs_json_arr(obs, "rbw_a")),
                    ("rbw_b", obs_json_arr(obs, "rbw_b")),
                    ("stack_a", obs_json_arr(obs, "stack_a")),
                    ("stack_b", obs_json_arr(obs, "stack_b")),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            let mut pos_sorted: Vec<i64> = positions.into_iter().collect();
            pos_sorted.sort();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mechanism)),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("filed_argc", Json::int(filed)),
                ("rbw_a", obs_json_arr(obs, "rbw_a")),
                ("rbw_b", obs_json_arr(obs, "rbw_b")),
                ("stack_a", obs_json_arr(obs, "stack_a")),
                ("stack_b", obs_json_arr(obs, "stack_b")),
                (
                    "positions",
                    Json::Arr(pos_sorted.iter().map(|p| Json::int(*p)).collect()),
                ),
                ("exits", exits_json(obs)),
            ]));
            promote_low(results, &module, &key, tag, evidence);
            bump_mechanism(&mut stats, mechanism);
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_pseudo_top_consumption_diverge(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    pseudo_top_both_variants(
        results,
        inputs,
        "inconclusive-variant-diverge",
        ("returned", "returned"),
        3,
        "pseudo-top-consumption-diverge",
        "layers:final-witness:pseudo-top-consumption-diverge",
    )
}

pub fn apply_pseudo_top_consumption_cycle(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    pseudo_top_both_variants(
        results,
        inputs,
        "observed",
        ("cycle", "cycle"),
        2,
        "pseudo-top-consumption-cycle",
        "layers:final-witness:pseudo-top-consumption-cycle",
    )
}

fn static_stack_top_pseudo(
    results: &mut Results,
    inputs: &FwInputs,
    min_positions: i64,
    mechanism: &str,
    tag: &str,
) -> RuleOut {
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let filed = match filed {
                Some(f) if f >= 5 => f,
                _ => continue,
            };
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            if own.map(|o| o.argc_stack) != Some(filed - 4) {
                continue;
            }
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o)
                    if matches!(
                        obs_str(o, "verdict").as_deref(),
                        Some("observed") | Some("inconclusive-variant-diverge")
                    ) =>
                {
                    *o
                }
                _ => continue,
            };
            if obs.get("filed_argc").and_then(|v| v.as_i64()) != Some(filed) {
                continue;
            }
            let stack_a = obs_ints(obs, "stack_a");
            let stack_b = obs_ints(obs, "stack_b");
            let rbw_a = obs_ints(obs, "rbw_a");
            let rbw_b = obs_ints(obs, "rbw_b");
            let positions: HashSet<i64> = rbw_a
                .iter()
                .chain(&rbw_b)
                .copied()
                .chain(stack_a.iter().chain(&stack_b).map(|s| 4 + s))
                .collect();
            let sources: Vec<String> =
                own.map(|o| o.stack_sources.clone()).unwrap_or_default();
            let mut reason: Option<String> = None;
            if !sources.is_empty()
                && sources.iter().all(|s| s == "V1-add-sp")
            {
                reason = Some("stack-top-address-take-only".into());
            } else if (positions.len() as i64) < min_positions {
                reason = Some(format!("consumed-positions-below-{min_positions}"));
            } else if (obs_str(obs, "exit_a").as_deref(), obs_str(obs, "exit_b").as_deref())
                != (Some("returned"), Some("returned"))
            {
                reason = Some("variant-not-returned".into());
            } else if stack_a
                .iter()
                .chain(&stack_b)
                .max()
                .map(|m| *m > filed - 5)
                .unwrap_or(false)
                || rbw_a.iter().chain(&rbw_b).max().map(|m| *m > 3).unwrap_or(false)
            {
                reason = Some("beyond-filed-read".into());
            } else if blocked(&evidence, None) {
                reason = Some("block-tag".into());
            }
            let mut pos_sorted: Vec<i64> = positions.into_iter().collect();
            pos_sorted.sort();
            let sources_json = Json::Arr(sources.into_iter().map(Json::Str).collect());
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mechanism)),
                    ("reason", Json::Str(reason)),
                    ("filed_argc", Json::int(filed)),
                    ("argc_stack", Json::int(filed - 4)),
                    ("stack_sources", sources_json),
                    (
                        "positions",
                        Json::Arr(pos_sorted.iter().map(|p| Json::int(*p)).collect()),
                    ),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mechanism)),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("filed_argc", Json::int(filed)),
                ("argc_stack", Json::int(filed - 4)),
                ("stack_sources", sources_json),
                (
                    "positions",
                    Json::Arr(pos_sorted.iter().map(|p| Json::int(*p)).collect()),
                ),
                ("exits", exits_json(obs)),
            ]));
            promote_low(results, &module, &key, tag, evidence);
            bump_mechanism(&mut stats, mechanism);
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_static_stack_top_pseudo(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    static_stack_top_pseudo(
        results,
        inputs,
        3,
        "static-stack-top-pseudo",
        "layers:final-witness:static-stack-top-pseudo",
    )
}

pub fn apply_filed0_pseudo_noargc(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    const TAG: &str = "layers:final-witness:filed0-pseudo-noargc";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut positive: HashSet<String> = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.prototype() == Some(&format!("void *{key}(void);")) {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                if argc != 0 {
                    positive.insert(key.clone());
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
                || proto.as_deref() == Some(&format!("void *{key}(void);"))
                || filed != Some(0)
            {
                continue;
            }
            if tag_n(&evidence, "callsites:", "-noargc") != 1
                || tag_n(&evidence, "callsites:", "-agree") != 0
                || blocked(&evidence, None)
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let real_body = own
                .map(|o| {
                    !o.is_stub
                        && !o.is_tailcall_alias
                        && o.wrapper_shape == "none"
                        && o.rbw_regs.is_empty()
                        && o.argc_stack == 0
                        && o.n_insns > 0
                })
                .unwrap_or(false);
            if !real_body {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed0-pseudo-noargc")),
                    ("reason", Json::str("body-witness-missing")),
                ]));
                continue;
            }
            let obs = detail.get(&(module.clone(), key.clone())).copied();
            if obs.map(|o| obs_str(o, "verdict")).flatten().as_deref() != Some("observed") {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed0-pseudo-noargc")),
                    ("reason", Json::str("no-pseudo-observation")),
                    (
                        "verdict",
                        obs.and_then(|o| o.get("verdict").cloned())
                            .unwrap_or(Json::Null),
                    ),
                ]));
                continue;
            }
            let obs = obs.unwrap();
            if obs.get("filed_argc").and_then(|v| v.as_i64()) != Some(0) {
                continue;
            }
            if !obs_ints(obs, "rbw_a").is_empty()
                || !obs_ints(obs, "rbw_b").is_empty()
                || !obs_ints(obs, "stack_a").is_empty()
                || !obs_ints(obs, "stack_b").is_empty()
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed0-pseudo-noargc")),
                    ("reason", Json::str("pseudo-reads-argument")),
                ]));
                continue;
            }
            if obs_str(obs, "exit_a").as_deref() != Some("returned")
                || obs_str(obs, "exit_b").as_deref() != Some("returned")
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed0-pseudo-noargc")),
                    ("reason", Json::str("variant-not-returned")),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            if positive.contains(&key) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed0-pseudo-noargc")),
                    ("reason", Json::str("same-name-argc-positive")),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("filed0-pseudo-noargc")),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            promote_low(results, &module, &key, TAG, evidence);
            bump_mechanism(&mut stats, "filed0-pseudo-noargc");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_placeholder_pseudo_noargc(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    const TAG: &str = "layers:final-witness:placeholder-pseudo-noargc";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut positive: HashSet<String> = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.usable() {
                if let Some(argc) = filed_argc_of(entry) {
                    if argc != 0 {
                        positive.insert(key.clone());
                    }
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none"))
                || export_kind.as_deref() == Some("data")
                || proto.as_deref() != Some(&format!("void *{key}(void);"))
            {
                continue;
            }
            if tag_n(&evidence, "callsites:", "-noargc") != 1
                || tag_n(&evidence, "callsites:", "-agree") != 0
                || blocked(&evidence, None)
                || stream_entry_verb(&key).is_some()
                || positive.contains(&key)
            {
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let real_body = own
                .map(|o| {
                    !o.is_stub
                        && !o.is_tailcall_alias
                        && o.wrapper_shape == "none"
                        && o.rbw_regs.is_empty()
                        && o.n_insns > 0
                })
                .unwrap_or(false);
            if !real_body {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-pseudo-noargc")),
                    ("reason", Json::str("body-witness-missing")),
                ]));
                continue;
            }
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o) if obs_str(o, "verdict").as_deref() == Some("observed") => *o,
                _ => continue,
            };
            if !obs_ints(obs, "rbw_a").is_empty() || !obs_ints(obs, "stack_a").is_empty() {
                continue;
            }
            if obs_str(obs, "exit_a").as_deref() != Some("returned")
                || obs_str(obs, "exit_b").as_deref() != Some("returned")
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-pseudo-noargc")),
                    ("reason", Json::str("variant-not-returned")),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("placeholder-pseudo-noargc")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "placeholder-pseudo-noargc");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_sibling_aggregate_callsites(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:sibling-aggregate-callsites";
    // Groups in sorted(norm) order; members (sorted module, sorted key).
    let mut groups: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let entry = results.entry(&module, &key).unwrap();
            if entry.get_str("export_kind") == Some("data") {
                continue;
            }
            groups
                .entry(norm_contract_name(&key).to_string())
                .or_default()
                .push((module.clone(), key));
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for (norm, group) in groups {
        let members: Vec<(String, String)> = group
            .iter()
            .filter(|(m, k)| {
                matches!(
                    results.entry(m, k).unwrap().confidence(),
                    Some("low") | Some("none")
                )
            })
            .cloned()
            .collect();
        if members.len() < 2 {
            continue;
        }
        let usable: Vec<(String, String)> = group
            .iter()
            .filter(|(m, k)| results.entry(m, k).unwrap().usable())
            .cloned()
            .collect();
        let mods: HashSet<String> =
            group.iter().map(|(m, _)| m.to_lowercase()).collect();
        let keys: HashSet<&String> = group.iter().map(|(_, k)| k).collect();
        let first_mod = mods.iter().next().cloned().unwrap_or_default();
        let strip_k = |m: &str| m.strip_prefix("k.").unwrap_or(m).to_string();
        let twin_group = keys.len() == 1
            && mods.iter().all(|m| strip_k(m) == strip_k(&first_mod));
        let lang_group = keys.len() > 1;
        if !twin_group && !lang_group {
            continue;
        }
        if stream_entry_verb(&norm).is_some() {
            continue;
        }
        let mut is_blocked = false;
        let (mut agree, mut noargc) = (0i64, 0i64);
        let mut filed_set: HashSet<Option<i64>> = HashSet::new();
        let mut placeholder_all = true;
        for (m, k) in &members {
            let entry = results.entry(m, k).unwrap();
            let ev = entry.evidence();
            if blocked(&ev, Some("conflict")) {
                is_blocked = true;
            }
            agree += tag_n(&ev, "callsites:", "-agree");
            noargc += tag_n(&ev, "callsites:", "-noargc");
            if entry.prototype() != Some(&format!("void *{k}(void);")) {
                placeholder_all = false;
                filed_set.insert(filed_argc_of(entry));
            }
        }
        let mut usable_argcs: HashSet<Option<i64>> = HashSet::new();
        for (m, k) in &usable {
            let entry = results.entry(m, k).unwrap();
            let ev = entry.evidence();
            if blocked(&ev, Some("conflict")) {
                is_blocked = true;
            }
            let proto = entry.prototype().unwrap_or("");
            if proto.contains("...") {
                is_blocked = true;
            }
            usable_argcs.insert(filed_argc_of(entry));
        }
        if is_blocked {
            continue;
        }
        let mechanism = if placeholder_all {
            if noargc < 2 || agree != 0 {
                continue;
            }
            if usable_argcs.iter().any(|a| *a != Some(0)) {
                continue;
            }
            "sibling-aggregate-noargc"
        } else {
            if members.iter().any(|(m, k)| {
                results.entry(m, k).unwrap().prototype()
                    == Some(&format!("void *{k}(void);"))
            }) {
                continue;
            }
            if filed_set.len() != 1 || filed_set.contains(&None) {
                continue;
            }
            if !usable_argcs.is_empty() && usable_argcs != filed_set {
                continue;
            }
            let filed = filed_set.iter().next().copied().flatten().unwrap_or(0);
            if filed < 1 || agree < 2 || noargc != 0 {
                continue;
            }
            "sibling-aggregate-agree"
        };
        for (module, key) in &members {
            let (proto, confidence, evidence) = {
                let entry = results.entry(module, key).unwrap();
                (
                    entry.prototype().map(|s| s.to_string()),
                    entry.confidence().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            let own = inputs
                .owncode
                .get(&(module.to_lowercase(), key.clone()));
            let body_ok = evidence.iter().any(|t| t == "r6:p6:sealed-zero")
                || own.map(|o| o.sealed_zero).unwrap_or(false)
                || own
                    .map(|o| {
                        !o.is_stub
                            && !o.is_tailcall_alias
                            && o.wrapper_shape == "none"
                            && o.rbw_regs.is_empty()
                            && o.n_insns > 0
                    })
                    .unwrap_or(false);
            if !body_ok {
                held.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(key)),
                    ("mechanism", Json::str(mechanism)),
                    ("reason", Json::str("body-witness-missing")),
                    ("group", Json::str(&norm)),
                ]));
                continue;
            }
            let new_proto = if placeholder_all {
                let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                    "void"
                } else {
                    "DWORD"
                };
                format!("{ret} {key}(void);")
            } else {
                proto.clone().unwrap_or_default()
            };
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("mechanism", Json::str(mechanism)),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("group", Json::str(&norm)),
                ("group_agree_sites", Json::int(agree)),
                ("group_noargc_sites", Json::int(noargc)),
                ("group_members", Json::int(members.len() as i64)),
            ]));
            let entry = results.entry_mut(module, key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, mechanism);
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// N/O/P/R/Y/X2/AA/U/BB/BC
// ---------------------------------------------------------------------------

fn donor_pool(
    results: &Results,
) -> HashMap<String, Vec<(String, String, i64, String)>> {
    let mut donors: HashMap<String, Vec<(String, String, i64, String)>> = HashMap::new();
    for (module, entries) in &results.modules {
        for (key, entry) in entries {
            if !entry.usable()
                || entry.get_str("export_kind") == Some("data")
                || key.starts_with("Ordinal_")
            {
                continue;
            }
            let proto = entry.prototype().unwrap_or("");
            if proto == format!("void *{key}(void);") || proto.contains("...") {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                donors
                    .entry(norm_contract_name(key).to_string())
                    .or_default()
                    .push((module.clone(), key.clone(), argc, proto.to_string()));
            }
        }
    }
    donors
}

fn majority_proto(candidates: Vec<String>) -> Option<String> {
    let mut counts: Vec<(String, i64)> = Vec::new();
    for c in candidates {
        match counts.iter_mut().find(|(p, _)| p == &c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    let best_n = counts.iter().map(|(_, n)| *n).max()?;
    counts
        .into_iter()
        .find(|(_, n)| *n == best_n)
        .map(|(p, _)| p)
}

pub fn apply_filed_correction_donor(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    const TAG: &str = "layers:final-witness:filed-correction-donor";
    let donors = donor_pool(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none"))
                || export_kind.as_deref() == Some("data")
                || key.starts_with("Ordinal_")
                || proto.as_deref() == Some(&format!("void *{key}(void);"))
            {
                continue;
            }
            let norm = norm_contract_name(&key).to_string();
            let pool: Vec<&(String, String, i64, String)> = donors
                .get(&norm)
                .map(|v| v.as_slice())
                .unwrap_or(&[])
                .iter()
                .filter(|d| d.0 != module)
                .collect();
            if pool.is_empty() {
                continue;
            }
            let argcs: HashSet<i64> = pool.iter().map(|d| d.2).collect();
            let filed = match filed {
                Some(f) if argcs != HashSet::from([f]) => f,
                _ => continue,
            };
            if argcs.len() != 1 {
                let mut sorted: Vec<i64> = argcs.into_iter().collect();
                sorted.sort();
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed-correction-donor")),
                    ("reason", Json::str("donors-disagree")),
                    ("filed_argc", Json::int(filed)),
                    (
                        "donor_argcs",
                        Json::Arr(sorted.iter().map(|a| Json::int(*a)).collect()),
                    ),
                ]));
                continue;
            }
            let donor_argc = pool[0].2;
            if evidence.iter().any(|t| {
                BLOCK_SUBSTRINGS
                    .iter()
                    .filter(|b| **b != "split" && **b != "conflict")
                    .any(|b| t.contains(b))
            }) {
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let stub_sealed = evidence.iter().any(|t| t == "owncode:stub")
                || evidence.iter().any(|t| t == "r6:p6:sealed-zero")
                || own.map(|o| o.is_stub || o.sealed_zero).unwrap_or(false);
            let site_symptom = evidence.iter().any(|t| t.contains("split"))
                || evidence
                    .iter()
                    .any(|t| t == "r6:p6:sealed-vs-sites-conflict");
            let own_count = evidence.iter().any(|t| {
                ["prologue", "stack", "passthrough", "transfer", "tailcall-alias"]
                    .iter()
                    .any(|kind| {
                        t.strip_prefix(&format!("owncode:{kind}-"))
                            .and_then(|r| r.strip_suffix("args"))
                            .map(|n| {
                                !n.is_empty()
                                    && n.chars().all(|c| c.is_ascii_digit())
                            })
                            .unwrap_or(false)
                    })
            });
            let reason = if pool.len() < 2 && norm.len() < 10 {
                Some("single-generic-donor")
            } else if !stub_sealed {
                Some("body-not-stub-sealed")
            } else if own_count {
                Some("own-code-count-supports-filed")
            } else if !site_symptom {
                Some("no-split-or-sealed-conflict")
            } else {
                None
            };
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("filed-correction-donor")),
                    ("reason", Json::str(reason)),
                    ("filed_argc", Json::int(filed)),
                    ("donor_argc", Json::int(donor_argc)),
                    ("donors", Json::int(pool.len() as i64)),
                ]));
                continue;
            }
            let new_proto = match majority_proto(
                pool.iter()
                    .filter_map(|d| rename_prototype(&d.3, &d.1, &key))
                    .collect(),
            ) {
                Some(p) => p,
                None => continue,
            };
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            let mut donor_modules: Vec<String> = pool
                .iter()
                .map(|d| d.0.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            donor_modules.sort();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("filed-correction-donor")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("filed_argc", Json::int(filed)),
                ("donor_argc", Json::int(donor_argc)),
                ("donors", Json::int(pool.len() as i64)),
                (
                    "donor_modules",
                    Json::Arr(donor_modules.into_iter().map(Json::Str).collect()),
                ),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "filed-correction-donor");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

fn stream_families(
    results: &Results,
    module: &str,
) -> Vec<(String, Vec<(String, &'static str)>)> {
    let mut fams: Vec<(String, Vec<(String, &'static str)>)> = Vec::new();
    if let Some((_, entries)) = results.modules.iter().find(|(n, _)| n == module) {
        for (key, _) in entries {
            if let Some(verb) = stream_entry_verb(key) {
                let prefix = stream_driver_family_prefix(key, verb);
                match fams.iter_mut().find(|(p, _)| p == &prefix) {
                    Some((_, members)) => members.push((key.clone(), verb)),
                    None => fams.push((prefix, vec![(key.clone(), verb)])),
                }
            }
        }
    }
    fams.sort_by(|a, b| a.0.cmp(&b.0));
    fams
}

fn contract_argc(inputs: &FwInputs, verb: &str) -> Option<i64> {
    if verb == "Init" {
        driver_init_argc(inputs.ce_version)
    } else {
        stream_driver_argc(verb)
    }
}

fn family_match_over(
    results: &Results,
    inputs: &FwInputs,
    module: &str,
    members: &[(String, &'static str)],
) -> (i64, i64) {
    let (mut match_n, mut over) = (0i64, 0i64);
    for (key, verb) in members {
        let entry = results.entry(module, key).unwrap();
        if !entry.usable() {
            continue;
        }
        if let (Some(want), Some(got)) =
            (contract_argc(inputs, verb), filed_argc_of(entry))
        {
            if got == want {
                match_n += 1;
            } else if got > want {
                over += 1;
            }
        }
    }
    (match_n, over)
}

pub fn apply_stream_verbset_corroboration(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:stream-verbset-corroboration";
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        for (_, members) in stream_families(results, &module) {
            let verbs: HashSet<&str> = members.iter().map(|(_, v)| *v).collect();
            let mut verbs_sorted: Vec<&str> = verbs.iter().copied().collect();
            verbs_sorted.sort();
            let (match_n, over) = family_match_over(results, inputs, &module, &members);
            let mut sorted_members = members.clone();
            sorted_members.sort();
            for (key, verb) in sorted_members {
                let (confidence, export_kind, proto, evidence, filed) = {
                    let entry = results.entry(&module, &key).unwrap();
                    (
                        entry.confidence().map(|s| s.to_string()),
                        entry.get_str("export_kind").map(|s| s.to_string()),
                        entry.prototype().map(|s| s.to_string()),
                        entry.evidence(),
                        filed_argc_of(entry),
                    )
                };
                if confidence.as_deref() != Some("low")
                    || export_kind.as_deref() == Some("data")
                    || !evidence
                        .iter()
                        .any(|t| t == &format!("ce:stream-driver-{verb}"))
                {
                    continue;
                }
                let want = contract_argc(inputs, verb);
                if want.is_none() || filed != want {
                    continue;
                }
                if verbs.len() < 4 || match_n < 1 || over != 0 {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("stream-verbset-corroboration")),
                        (
                            "reason",
                            Json::str(if over != 0 {
                                "family-overcount"
                            } else if verbs.len() < 4 {
                                "verbset-below-4"
                            } else {
                                "family-match-below-1"
                            }),
                        ),
                        (
                            "verbs",
                            Json::Arr(
                                verbs_sorted.iter().map(|v| Json::str(v)).collect(),
                            ),
                        ),
                        ("family_match", Json::int(match_n)),
                        ("family_over", Json::int(over)),
                    ]));
                    continue;
                }
                changes.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("stream-verbset-corroboration")),
                    (
                        "old_prototype",
                        proto.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        proto.map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("old_tier", Json::str("low")),
                    ("new_tier", Json::str("medium")),
                    ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                    ("verb", Json::str(verb)),
                    (
                        "verbs",
                        Json::Arr(verbs_sorted.iter().map(|v| Json::str(v)).collect()),
                    ),
                    ("family_match", Json::int(match_n)),
                    ("family_over", Json::int(over)),
                ]));
                promote_low(results, &module, &key, TAG, evidence);
                bump_mechanism(&mut stats, "stream-verbset-corroboration");
            }
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_stream_contract_independent_filed(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:stream-contract-independent-filed";
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for (_, members) in stream_families(results, &module) {
            let verbs: HashSet<&str> = members.iter().map(|(_, v)| *v).collect();
            let mut verbs_sorted: Vec<&str> = verbs.iter().copied().collect();
            verbs_sorted.sort();
            let (match_n, over) = family_match_over(results, inputs, &module, &members);
            let mut sorted_members = members.clone();
            sorted_members.sort();
            for (key, verb) in sorted_members {
                let (confidence, export_kind, proto, evidence, filed) = {
                    let entry = results.entry(&module, &key).unwrap();
                    (
                        entry.confidence().map(|s| s.to_string()),
                        entry.get_str("export_kind").map(|s| s.to_string()),
                        entry.prototype().map(|s| s.to_string()),
                        entry.evidence(),
                        filed_argc_of(entry),
                    )
                };
                if confidence.as_deref() != Some("low")
                    || export_kind.as_deref() == Some("data")
                    || evidence
                        .iter()
                        .any(|t| t == &format!("ce:stream-driver-{verb}"))
                {
                    continue;
                }
                let want = match contract_argc(inputs, verb) {
                    Some(w) if filed == Some(w) => w,
                    _ => continue,
                };
                let independent = tag_n(&evidence, "callsites:", "-agree") >= 1
                    || evidence
                        .iter()
                        .any(|t| t == &format!("owncode:prologue-{want}args"));
                if !independent {
                    continue;
                }
                let reason = if tag_n(&evidence, "callsites:", "-noargc") != 0 {
                    Some("noargc-sites-refute")
                } else if blocked(&evidence, None) {
                    Some("block-tag")
                } else if over != 0 {
                    Some("family-overcount")
                } else if match_n < 3 && !(verbs.len() >= 4 && match_n >= 1) {
                    Some("family-match-below-3")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        (
                            "mechanism",
                            Json::str("stream-contract-independent-filed"),
                        ),
                        ("reason", Json::str(reason)),
                        ("verb", Json::str(verb)),
                        ("family_match", Json::int(match_n)),
                        ("family_over", Json::int(over)),
                        (
                            "verbs",
                            Json::Arr(
                                verbs_sorted.iter().map(|v| Json::str(v)).collect(),
                            ),
                        ),
                    ]));
                    continue;
                }
                changes.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    (
                        "mechanism",
                        Json::str("stream-contract-independent-filed"),
                    ),
                    (
                        "old_prototype",
                        proto.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        proto.map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("old_tier", Json::str("low")),
                    ("new_tier", Json::str("medium")),
                    ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                    ("verb", Json::str(verb)),
                    ("family_match", Json::int(match_n)),
                    ("family_over", Json::int(over)),
                    (
                        "verbs",
                        Json::Arr(verbs_sorted.iter().map(|v| Json::str(v)).collect()),
                    ),
                ]));
                promote_low(results, &module, &key, TAG, evidence);
            }
        }
    }
    let stats = stats_for("stream-contract-independent-filed", &changes, &held);
    (changes, held, stats)
}

/// Python `_stats`: by_mechanism present only when changes exist.
pub(crate) fn stats_for(mechanism: &str, changes: &[Json], held: &[Json]) -> Json {
    obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(changes.len() as i64)),
        ("held", Json::int(held.len() as i64)),
        (
            "by_mechanism",
            if changes.is_empty() {
                Json::Obj(Vec::new())
            } else {
                Json::Obj(vec![(
                    mechanism.to_string(),
                    Json::int(changes.len() as i64),
                )])
            },
        ),
        ("source", Json::str("internal-derivation")),
    ])
}


/// Own-engine zero-signature witness (WINCE_OWN_SIG_GATE):
/// targeted decompiler used no argument in a real-sized body.
/// Substitutes for the full-mode void-sig tag where a rule
/// already carries its own body/pseudo witnesses.
fn own_zero_witness(inputs: &FwInputs, mlow: &str, key: &str) -> bool {
    if !crate::layers_agree::own_sig_gate_enabled() {
        return false;
    }
    match ghidra_row(inputs, mlow, key) {
        Some(g) => {
            g.get("argc_used").and_then(|v| v.as_i64()) == Some(0)
                && g.get("decompile_ok").map(|v| json_truthy(v)).unwrap_or(false)
                && g.get("body_size").and_then(|v| v.as_i64()).unwrap_or(0) >= 16
        }
        None => false,
    }
}

pub fn apply_placeholder_body_witness_noargc(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:placeholder-body-witness-noargc";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut positive: HashSet<String> = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.prototype() == Some(&format!("void *{key}(void);")) {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                if argc != 0 {
                    positive.insert(key.clone());
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none"))
                || export_kind.as_deref() == Some("data")
                || proto.as_deref() != Some(&format!("void *{key}(void);"))
                || (!evidence
                    .iter()
                    .any(|t| t == "layers:ghidra-analyzer:void-sig")
                    && !own_zero_witness(inputs, &mlow, &key))
                || tag_n(&evidence, "callsites:", "-agree") != 0
                || blocked(&evidence, None)
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let real_body = own
                .map(|o| {
                    !o.is_stub
                        && !o.is_tailcall_alias
                        && o.wrapper_shape == "none"
                        && o.rbw_regs.is_empty()
                        && o.n_insns > 0
                })
                .unwrap_or(false);
            if !real_body {
                continue;
            }
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o) if obs_str(o, "verdict").as_deref() == Some("observed") => *o,
                _ => continue,
            };
            // Own-zero substitute only: zero consumption on a
            // trivial early-exit path that never reaches a call
            // is weak evidence (the body may simply not have
            // touched its arguments yet).  Require the executed
            // body to have reached at least one stubbed call,
            // as the ANALYSIS-signature cases all do.
            if !evidence
                .iter()
                .any(|t| t == "layers:ghidra-analyzer:void-sig")
                && obs.get("stubbed").and_then(|v| v.as_i64()).unwrap_or(0) < 1
            {
                continue;
            }
            if !obs_ints(obs, "rbw_a").is_empty() || !obs_ints(obs, "stack_a").is_empty() {
                continue;
            }
            if obs_str(obs, "exit_a").as_deref() != Some("returned")
                || obs_str(obs, "exit_b").as_deref() != Some("returned")
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-body-witness-noargc")),
                    ("reason", Json::str("variant-not-returned")),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            if positive.contains(&key) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("placeholder-body-witness-noargc")),
                    ("reason", Json::str("same-name-argc-positive")),
                ]));
                continue;
            }
            let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("placeholder-body-witness-noargc")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "placeholder-body-witness-noargc");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_sealed_sites_second_witness(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:sealed-sites-second-witness";
    let sites_map = sites_by_target(inputs);
    let mut usable_argc_by_name: HashMap<String, HashSet<i64>> = HashMap::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.usable() {
                if let Some(argc) = filed_argc_of(entry) {
                    usable_argc_by_name
                        .entry(norm_contract_name(key).to_string())
                        .or_default()
                        .insert(argc);
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    // R1/R2
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
                || !evidence
                    .iter()
                    .any(|t| t == "r6:p6:sealed-vs-sites-conflict")
                || blocked(&evidence, Some("conflict"))
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let filed = match filed {
                Some(f) if (1..=4).contains(&f) => f,
                _ => continue,
            };
            let n_agree = tag_n(&evidence, "callsites:", "-agree");
            let n_nand = tag_n(&evidence, "nand:callsites:", "-agree");
            let donor_argcs = usable_argc_by_name
                .get(norm_contract_name(&key))
                .cloned()
                .unwrap_or_default();
            if !donor_argcs.is_empty() && donor_argcs != HashSet::from([filed]) {
                if n_agree >= 3 || n_agree + n_nand >= 4 {
                    let mut sorted: Vec<i64> = donor_argcs.into_iter().collect();
                    sorted.sort();
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("sealed-sites-second-witness")),
                        ("reason", Json::str("usable-donor-contradicts")),
                        ("filed_argc", Json::int(filed)),
                        (
                            "donor_argcs",
                            Json::Arr(sorted.iter().map(|a| Json::int(*a)).collect()),
                        ),
                        ("sites", Json::int(n_agree)),
                        ("nand_sites", Json::int(n_nand)),
                    ]));
                }
                continue;
            }
            if n_agree >= 1 && n_nand >= 1 && n_agree + n_nand >= 4 {
                changes.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("sealed-sites-rom-nand")),
                    (
                        "old_prototype",
                        proto.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        proto.map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "old_tier",
                        confidence.map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                    ("sites", Json::int(n_agree)),
                    ("nand_sites", Json::int(n_nand)),
                ]));
                promote_low(results, &module, &key, TAG, evidence);
                bump_mechanism(&mut stats, "sealed-sites-rom-nand");
                continue;
            }
            if n_agree < 3 {
                continue;
            }
            let sites = sites_map
                .get(&(mlow.clone(), key.clone()))
                .cloned()
                .unwrap_or_default();
            let agreeing: Vec<(String, &CallSite)> =
                sites.into_iter().filter(|(_, s)| s.argc.is_some()).collect();
            let top = (filed - 1).to_string();
            let deliberate = agreeing
                .iter()
                .filter(|(_, s)| {
                    s.arg_strong
                        .iter()
                        .find(|(k, _)| k == &top)
                        .map(|(_, v)| json_truthy(v))
                        .unwrap_or(false)
                        || s.arg_consts
                            .iter()
                            .find(|(k, _)| k == &top)
                            .map(|(_, v)| json_truthy(v))
                            .unwrap_or(false)
                })
                .count();
            if agreeing.len() < 3 || deliberate * 2 < agreeing.len() {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("sealed-sites-deliberate")),
                    ("reason", Json::str("top-setup-not-deliberate")),
                    ("sites", Json::int(n_agree)),
                    ("deliberate", Json::int(deliberate as i64)),
                    ("agreeing_sites", Json::int(agreeing.len() as i64)),
                ]));
                continue;
            }
            let callers: HashSet<&str> = agreeing.iter().map(|(c, _)| c.as_str()).collect();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("sealed-sites-deliberate")),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("sites", Json::int(n_agree)),
                ("caller_modules", Json::int(callers.len() as i64)),
                ("deliberate_top", Json::int(deliberate as i64)),
                ("agreeing_sites", Json::int(agreeing.len() as i64)),
            ]));
            promote_low(results, &module, &key, TAG, evidence);
            bump_mechanism(&mut stats, "sealed-sites-deliberate");
        }
    }
    // R3
    let groups = norm_groups(results);
    for (norm, group) in groups {
        let members: Vec<(String, String)> = group
            .iter()
            .filter(|(m, k)| {
                matches!(
                    results.entry(m, k).unwrap().confidence(),
                    Some("low") | Some("none")
                )
            })
            .cloned()
            .collect();
        if members.len() < 2
            || group
                .iter()
                .any(|(m, k)| results.entry(m, k).unwrap().usable())
            || !twin_or_lang_group(&members)
            || stream_entry_verb(&norm).is_some()
        {
            continue;
        }
        let mut filed_set: HashSet<Option<i64>> = HashSet::new();
        let mut agree_each: Vec<i64> = Vec::new();
        let mut is_blocked = false;
        for (m, k) in &members {
            let entry = results.entry(m, k).unwrap();
            let ev = entry.evidence();
            if blocked(&ev, Some("conflict"))
                || tag_n(&ev, "callsites:", "-noargc") != 0
                || entry.prototype() == Some(&format!("void *{k}(void);"))
            {
                is_blocked = true;
            }
            agree_each.push(tag_n(&ev, "callsites:", "-agree"));
            filed_set.insert(filed_argc_of(entry));
        }
        if is_blocked
            || filed_set.len() != 1
            || filed_set.contains(&None)
            || filed_set.iter().next().copied().flatten().unwrap_or(0) < 1
            || agree_each.iter().min().copied().unwrap_or(0) < 1
            || agree_each.iter().sum::<i64>() < 2
        {
            continue;
        }
        for (module, key) in &members {
            let (proto, confidence, evidence) = {
                let entry = results.entry(module, key).unwrap();
                (
                    entry.prototype().map(|s| s.to_string()),
                    entry.confidence().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            let own = inputs.owncode.get(&(module.to_lowercase(), key.clone()));
            let stub_sealed = evidence.iter().any(|t| t == "owncode:stub")
                || evidence.iter().any(|t| t == "r6:p6:sealed-zero")
                || own.map(|o| o.is_stub || o.sealed_zero).unwrap_or(false);
            if !stub_sealed {
                held.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(key)),
                    ("mechanism", Json::str("sibling-aggregate-stub")),
                    ("reason", Json::str("body-not-stub-sealed")),
                    ("group", Json::str(&norm)),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("mechanism", Json::str("sibling-aggregate-stub")),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("group", Json::str(&norm)),
                (
                    "group_agree_sites",
                    Json::int(agree_each.iter().sum::<i64>()),
                ),
                ("group_members", Json::int(members.len() as i64)),
            ]));
            promote_low(results, module, key, TAG, evidence);
            bump_mechanism(&mut stats, "sibling-aggregate-stub");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub(crate) fn norm_groups(
    results: &Results,
) -> std::collections::BTreeMap<String, Vec<(String, String)>> {
    let mut groups: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            if results.entry(&module, &key).unwrap().get_str("export_kind")
                == Some("data")
            {
                continue;
            }
            groups
                .entry(norm_contract_name(&key).to_string())
                .or_default()
                .push((module.clone(), key));
        }
    }
    groups
}

pub(crate) fn twin_or_lang_group(members: &[(String, String)]) -> bool {
    let mods: HashSet<String> = members.iter().map(|(m, _)| m.to_lowercase()).collect();
    let keys: HashSet<&String> = members.iter().map(|(_, k)| k).collect();
    let first = mods.iter().next().cloned().unwrap_or_default();
    let strip_k = |m: &str| m.strip_prefix("k.").unwrap_or(m).to_string();
    (keys.len() == 1 && mods.iter().all(|m| strip_k(m) == strip_k(&first)))
        || keys.len() > 1
}

pub(crate) fn exact_prefix_obs(obs: &Json, argc: i64) -> bool {
    let want_rbw: Vec<i64> = (0..argc.min(4)).collect();
    let want_stack: Vec<i64> = if argc > 4 {
        (0..argc - 4).collect()
    } else {
        Vec::new()
    };
    obs_ints(obs, "rbw_a") == want_rbw
        && obs_ints(obs, "rbw_b") == want_rbw
        && obs_ints(obs, "stack_a") == want_stack
        && obs_ints(obs, "stack_b") == want_stack
}

pub fn apply_pseudo_exact_consumption_diverge(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:pseudo-exact-consumption-diverge";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if confidence.as_deref() != Some("low")
                || export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let filed = match filed {
                Some(f) if (1..=20).contains(&f) => f,
                _ => continue,
            };
            let obs = match detail.get(&(module.clone(), key.clone())) {
                Some(o) if obs_str(o, "verdict").as_deref() != Some("observed") => *o,
                _ => continue,
            };
            if obs.get("filed_argc").and_then(|v| v.as_i64()) != Some(filed)
                || !exact_prefix_obs(obs, filed)
            {
                continue;
            }
            let exits = (
                obs_str(obs, "exit_a"),
                obs_str(obs, "exit_b"),
            );
            let reason = if exits.0.as_deref() != Some("returned")
                && exits.1.as_deref() != Some("returned")
            {
                Some("no-returning-variant")
            } else if exits.0.as_deref() == Some("error")
                || exits.1.as_deref() == Some("error")
            {
                Some("error-variant")
            } else if tag_n(&evidence, "callsites:", "-noargc") != 0 {
                Some("noargc-sites-refute")
            } else if blocked(&evidence, None) {
                Some("block-tag")
            } else {
                None
            };
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("pseudo-exact-consumption-diverge")),
                    ("reason", Json::str(reason)),
                    ("filed_argc", Json::int(filed)),
                    ("exits", exits_json(obs)),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("pseudo-exact-consumption-diverge")),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("filed_argc", Json::int(filed)),
                ("exits", exits_json(obs)),
                (
                    "verdict",
                    obs.get("verdict").cloned().unwrap_or(Json::Null),
                ),
            ]));
            promote_low(results, &module, &key, TAG, evidence);
            bump_mechanism(&mut stats, "pseudo-exact-consumption-diverge");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_static_stack_top_pseudo_2pos(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    static_stack_top_pseudo(
        results,
        inputs,
        2,
        "static-stack-top-pseudo-2pos",
        "layers:final-witness:static-stack-top-pseudo-2pos",
    )
}

pub fn apply_twin_trap_forward_aggregate(
    results: &mut Results,
    _inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:twin-trap-forward-aggregate";
    let mut changes = Vec::new();
    let held = Vec::new();
    let mut stats = stats();
    for (norm, group) in norm_groups(results) {
        let members: Vec<(String, String)> = group
            .iter()
            .filter(|(m, k)| {
                matches!(
                    results.entry(m, k).unwrap().confidence(),
                    Some("low") | Some("none")
                )
            })
            .cloned()
            .collect();
        if members.len() < 2
            || group
                .iter()
                .any(|(m, k)| results.entry(m, k).unwrap().usable())
            || !twin_or_lang_group(&members)
            || stream_entry_verb(&norm).is_some()
        {
            continue;
        }
        let mut filed_set: HashSet<Option<i64>> = HashSet::new();
        let mut ok = true;
        for (m, k) in &members {
            let entry = results.entry(m, k).unwrap();
            let ev = entry.evidence();
            let argc = filed_argc_of(entry);
            filed_set.insert(argc);
            // ^round\d+:(trap-fwd|rule-e)-(\d+)args$
            let trap_n = ev
                .iter()
                .filter_map(|t| {
                    let rest = t.strip_prefix("round")?;
                    let (num, rest) = rest.split_once(':')?;
                    if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    let rest = rest
                        .strip_prefix("trap-fwd-")
                        .or_else(|| rest.strip_prefix("rule-e-"))?;
                    let n = rest.strip_suffix("args")?;
                    if n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    n.parse::<i64>().ok()
                })
                .max()
                .unwrap_or(0);
            if argc.map(|a| a < 1).unwrap_or(true)
                || trap_n != argc.unwrap_or(-1)
                || tag_n(&ev, "callsites:", "-noargc") != 0
                || blocked(&ev, None)
            {
                ok = false;
            }
        }
        if !ok || filed_set.len() != 1 {
            continue;
        }
        let filed = filed_set.iter().next().copied().flatten().unwrap_or(0);
        for (module, key) in &members {
            let (proto, confidence, evidence) = {
                let entry = results.entry(module, key).unwrap();
                (
                    entry.prototype().map(|s| s.to_string()),
                    entry.confidence().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("mechanism", Json::str("twin-trap-forward-aggregate")),
                (
                    "old_prototype",
                    proto.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("group", Json::str(&norm)),
                ("group_members", Json::int(members.len() as i64)),
                ("filed_argc", Json::int(filed)),
            ]));
            promote_low(results, module, key, TAG, evidence);
            bump_mechanism(&mut stats, "twin-trap-forward-aggregate");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

fn alias_top_consumed(obs: &Json, alias_argc: i64) -> bool {
    if alias_argc == 0 {
        return exact_prefix_obs(obs, 0);
    }
    let mut positions: HashSet<i64> = HashSet::new();
    for (rbw_key, stack_key) in [("rbw_a", "stack_a"), ("rbw_b", "stack_b")] {
        let rbw = obs_ints(obs, rbw_key);
        let stack = obs_ints(obs, stack_key);
        if rbw.iter().any(|r| *r >= alias_argc.min(4)) {
            return false;
        }
        if stack.iter().max().map(|m| *m > alias_argc - 5).unwrap_or(false) {
            return false;
        }
        positions.extend(rbw);
        positions.extend(stack.iter().map(|x| 4 + x));
    }
    positions.contains(&(alias_argc - 1)) && positions.len() >= 2
}

pub fn apply_tailcall_alias_pseudo(results: &mut Results, inputs: &FwInputs) -> RuleOut {
    const TAG: &str = "layers:final-witness:tailcall-alias-pseudo";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut positive: HashSet<String> = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if entry.prototype() == Some(&format!("void *{key}(void);")) {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                if argc != 0 {
                    positive.insert(key.clone());
                }
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let mut stats = stats();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let (confidence, export_kind, proto, evidence, filed) = {
                let entry = results.entry(&module, &key).unwrap();
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.prototype().map(|s| s.to_string()),
                    entry.evidence(),
                    filed_argc_of(entry),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none"))
                || export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let own = inputs.owncode.get(&(mlow.clone(), key.clone()));
            let is_alias = own
                .map(|o| o.is_tailcall_alias || o.wrapper_shape == "tailcall-alias")
                .unwrap_or(false);
            if !is_alias {
                continue;
            }
            let alias_argc = own.and_then(|o| o.alias_argc);
            let obs = detail.get(&(module.clone(), key.clone())).copied();
            if alias_argc.is_none() || obs.is_none() {
                if obs.is_some() || alias_argc.is_some() {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("tailcall-alias-pseudo")),
                        (
                            "reason",
                            Json::str(if alias_argc.is_none() {
                                "alias-argc-unresolved"
                            } else {
                                "no-pseudo-observation"
                            }),
                        ),
                        (
                            "alias_argc",
                            alias_argc.map(Json::int).unwrap_or(Json::Null),
                        ),
                        (
                            "alias_target_key",
                            own.and_then(|o| o.alias_target_key.clone())
                                .map(Json::Str)
                                .unwrap_or(Json::Null),
                        ),
                    ]));
                }
                continue;
            }
            let alias_argc = alias_argc.unwrap();
            let obs = obs.unwrap();
            let placeholder = proto.as_deref() == Some(&format!("void *{key}(void);"));
            let reason = if !placeholder && filed != Some(alias_argc) {
                Some("filed-argc-contradicts-alias")
            } else if obs_str(obs, "exit_a").as_deref() != Some("returned")
                || obs_str(obs, "exit_b").as_deref() != Some("returned")
            {
                Some("variant-not-returned")
            } else if !alias_top_consumed(obs, alias_argc) {
                Some("executed-top-not-consumed")
            } else if alias_argc == 0
                && tag_n(&evidence, "callsites:", "-agree") != 0
            {
                Some("agree-sites-refute-zero")
            } else if alias_argc > 0
                && tag_n(&evidence, "callsites:", "-noargc") != 0
            {
                Some("noargc-sites-refute")
            } else if alias_argc == 0 && positive.contains(&key) {
                Some("same-name-argc-positive")
            } else if stream_entry_verb(&key).is_some() {
                Some("stream-verb")
            } else if blocked(&evidence, None) {
                Some("block-tag")
            } else {
                None
            };
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str("tailcall-alias-pseudo")),
                    ("reason", Json::str(reason)),
                    ("alias_argc", Json::int(alias_argc)),
                    (
                        "filed_argc",
                        filed.map(Json::int).unwrap_or(Json::Null),
                    ),
                    ("exits", exits_json(obs)),
                    (
                        "rbw_a",
                        obs.get("rbw_a").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "stack_a",
                        obs.get("stack_a").cloned().unwrap_or(Json::Null),
                    ),
                ]));
                continue;
            }
            let new_proto = if placeholder {
                let ret = if evidence.iter().any(|t| t == "owncode:no-retval")
                    || own.and_then(|o| o.alias_returns_value) == Some(false)
                {
                    "void"
                } else {
                    "DWORD"
                };
                if alias_argc == 0 {
                    format!("{ret} {key}(void);")
                } else {
                    let args: Vec<String> =
                        (0..alias_argc).map(|i| format!("DWORD a{i}")).collect();
                    format!("{ret} {key}({});", args.join(", "))
                }
            } else {
                proto.clone().unwrap_or_default()
            };
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("tailcall-alias-pseudo")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("alias_argc", Json::int(alias_argc)),
                (
                    "alias_target_key",
                    own.and_then(|o| o.alias_target_key.clone())
                        .map(Json::Str)
                        .unwrap_or(Json::Null),
                ),
                (
                    "alias_target_rbw",
                    own.and_then(|o| o.alias_target_rbw.clone())
                        .map(|v| {
                            Json::Arr(
                                v.iter().map(|x| Json::int(*x as i64)).collect(),
                            )
                        })
                        .unwrap_or(Json::Null),
                ),
            ]));
            let entry = results.entry_mut(&module, &key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            bump_mechanism(&mut stats, "tailcall-alias-pseudo");
        }
    }
    let stats = finish_stats(stats, &changes, &held);
    (changes, held, stats)
}

pub fn apply_twin_forward_aggregate_mixed(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:twin-forward-aggregate-mixed";
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for (norm, group) in norm_groups(results) {
        let members: Vec<(String, String)> = group
            .iter()
            .filter(|(m, k)| {
                matches!(
                    results.entry(m, k).unwrap().confidence(),
                    Some("low") | Some("none")
                )
            })
            .cloned()
            .collect();
        if members.len() < 2
            || group
                .iter()
                .any(|(m, k)| results.entry(m, k).unwrap().usable())
            || !twin_or_lang_group(&members)
            || stream_entry_verb(&norm).is_some()
        {
            continue;
        }
        let mut ks: HashSet<i64> = HashSet::new();
        let mut shape_ok = true;
        for (m, k) in &members {
            let own = inputs.owncode.get(&(m.to_lowercase(), k.clone()));
            let live: Vec<i64> = own
                .map(|o| o.indirect_call_live.iter().map(|x| *x as i64).collect())
                .unwrap_or_default();
            let live_at: Vec<i64> = own
                .map(|o| o.live_at_call.iter().map(|x| *x as i64).collect())
                .unwrap_or_default();
            if live.is_empty()
                || live != (0..live.len() as i64).collect::<Vec<_>>()
                || live_at != live
            {
                shape_ok = false;
                break;
            }
            ks.insert(live.len() as i64);
        }
        if !shape_ok || ks.len() != 1 {
            continue;
        }
        let k = *ks.iter().next().unwrap();
        let mut reason: Option<&str> = None;
        let mut trap_member = false;
        let mut anchor = false;
        for (m, key) in &members {
            let own = inputs.owncode.get(&(m.to_lowercase(), key.clone()));
            let origins: Vec<String> = own
                .map(|o| o.indirect_call_target_origins.clone())
                .unwrap_or_default();
            if origins.is_empty()
                || origins.iter().any(|o| {
                    !matches!(
                        o.as_str(),
                        "pc_literal"
                            | "const"
                            | "pc_literal_deref"
                            | "pc_literal_deref_outside"
                    )
                })
            {
                reason = Some("forward-origin-not-trap-or-struct");
                break;
            }
            if origins.iter().any(|o| o == "pc_literal" || o == "const")
                && own
                    .map(|o| {
                        o.indirect_call_targets
                            .iter()
                            .any(|t| t.2)
                    })
                    .unwrap_or(false)
            {
                trap_member = true;
            }
            let entry = results.entry(m, key).unwrap();
            let evidence = entry.evidence();
            let filed = filed_argc_of(entry);
            if filed.is_none() {
                reason = Some("filed-argc-unparseable");
                break;
            }
            let filed = filed.unwrap();
            if filed == k {
                anchor = true;
            } else if filed != 0
                || entry.prototype() != Some(&format!("void *{key}(void);"))
            {
                reason = Some("filed-argc-contradicts-prefix");
                break;
            }
            if tag_n(&evidence, "callsites:", "-noargc") != 0 {
                reason = Some("noargc-sites-refute");
                break;
            }
            if blocked(&evidence, None) {
                reason = Some("block-tag");
                break;
            }
        }
        if reason.is_none() && !trap_member {
            reason = Some("no-trap-origin-member");
        }
        if reason.is_none() && !anchor {
            reason = Some("no-filed-anchor");
        }
        if let Some(reason) = reason {
            for (m, key) in &members {
                held.push(obj(vec![
                    ("module", Json::str(m)),
                    ("export", Json::str(key)),
                    ("mechanism", Json::str("twin-forward-aggregate-mixed")),
                    ("reason", Json::str(reason)),
                    ("group", Json::str(&norm)),
                    ("prefix_argc", Json::int(k)),
                    ("group_members", Json::int(members.len() as i64)),
                ]));
            }
            continue;
        }
        for (module, key) in &members {
            let (proto, confidence, evidence) = {
                let entry = results.entry(module, key).unwrap();
                (
                    entry.prototype().map(|s| s.to_string()),
                    entry.confidence().map(|s| s.to_string()),
                    entry.evidence(),
                )
            };
            let placeholder =
                proto.as_deref() == Some(&format!("void *{key}(void);"));
            let new_proto = if placeholder {
                let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                    "void"
                } else {
                    "DWORD"
                };
                let args: Vec<String> =
                    (0..k).map(|i| format!("DWORD a{i}")).collect();
                format!("{ret} {key}({});", args.join(", "))
            } else {
                proto.clone().unwrap_or_default()
            };
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("mechanism", Json::str("twin-forward-aggregate-mixed")),
                (
                    "old_prototype",
                    proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    confidence.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("group", Json::str(&norm)),
                ("group_members", Json::int(members.len() as i64)),
                ("prefix_argc", Json::int(k)),
            ]));
            let mut ev = evidence;
            if !ev.iter().any(|t| t == TAG) {
                ev.push(TAG.into());
            }
            let entry = results.entry_mut(module, key).unwrap();
            entry.set("prototype", Json::Str(new_proto));
            entry.set("sig_source", Json::str("inferred"));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set_evidence(ev);
        }
    }
    let stats = stats_for("twin-forward-aggregate-mixed", &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// BG/BH/BF/BJ/BK1/BK2/BK3/BK4/BK7 helpers + rules
// ---------------------------------------------------------------------------

fn promote_medium(
    results: &mut Results,
    module: &str,
    key: &str,
    mut evidence: Vec<String>,
    tag: &str,
    new_proto: Option<String>,
) {
    if !evidence.iter().any(|t| t == tag) {
        evidence.push(tag.to_string());
    }
    let entry = results.entry_mut(module, key).unwrap();
    if let Some(p) = new_proto {
        entry.set("prototype", Json::Str(p));
        entry.set("sig_source", Json::str("inferred"));
    }
    entry.set("sig_confidence", Json::str("medium"));
    entry.set_evidence(evidence);
}

fn is_placeholder_proto(proto: Option<&str>, key: &str) -> bool {
    proto == Some(&format!("void *{key}(void);"))
}

fn agree_n(evidence: &[String]) -> i64 {
    tag_n(evidence, "callsites:", "-agree")
}
fn noargc_n(evidence: &[String]) -> i64 {
    tag_n(evidence, "callsites:", "-noargc")
}
fn nand_agree_n(evidence: &[String]) -> i64 {
    tag_n(evidence, "nand:callsites:", "-agree")
}
fn nand_noargc_n(evidence: &[String]) -> i64 {
    tag_n(evidence, "nand:callsites:", "-noargc")
}

fn blocked_excl(evidence: &[String], excludes: &[&str]) -> bool {
    evidence.iter().any(|t| {
        BLOCK_SUBSTRINGS
            .iter()
            .filter(|b| !excludes.contains(b))
            .any(|b| t.contains(b))
    })
}

fn jopt_str(v: &Option<String>) -> Json {
    v.clone().map(Json::Str).unwrap_or(Json::Null)
}
fn jopt_i64(v: Option<i64>) -> Json {
    v.map(Json::int).unwrap_or(Json::Null)
}
fn jarr_i64(v: &[i64]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x)).collect())
}
fn jarr_u8(v: &[u8]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x as i64)).collect())
}
fn jarr_str(v: &[String]) -> Json {
    Json::Arr(v.iter().map(|x| Json::Str(x.clone())).collect())
}

fn own_of<'a>(inputs: &FwInputs<'a>, module: &str, key: &str) -> Option<&'a OwnCode> {
    inputs.owncode.get(&(module.to_lowercase(), key.to_string()))
}

/// Module bytes by lower-case name; later module wins, as in a
/// `{name.lower(): bytes}` dict. Sorted by lower-case name.
fn dedup_mods_sorted<'a>(inputs: &FwInputs<'a>) -> Vec<&'a Mod> {
    let mut map: BTreeMap<String, &Mod> = BTreeMap::new();
    for m in inputs.mods {
        map.insert(m.name.to_lowercase(), m);
    }
    map.into_values().collect()
}

fn mod_for_lower<'a>(inputs: &FwInputs<'a>, lower: &str) -> Option<&'a Mod> {
    inputs
        .mods
        .iter()
        .rev()
        .find(|m| m.name.to_lowercase() == lower)
}

fn export_key_of(e: &crate::pe::Export) -> String {
    e.name
        .clone()
        .unwrap_or_else(|| format!("Ordinal_{}", e.ordinal))
}

fn by_dll_ord(inputs: &FwInputs) -> HashMap<(String, i64), String> {
    let mut out = HashMap::new();
    for m in dedup_mods_sorted(inputs) {
        for e in &m.pe.exports {
            out.insert(
                (m.name.to_lowercase(), e.ordinal as i64),
                export_key_of(e),
            );
        }
    }
    out
}

fn resolve_ordinal_key(
    dll: &str,
    key: &str,
    map: &HashMap<(String, i64), String>,
) -> String {
    if let Some(rest) = key.strip_prefix("Ordinal_") {
        // Python int(key.split("_",1)[1]): "Ordinal_1_2" fails.
        if let Ok(ordinal) = rest.parse::<i64>() {
            if let Some(k) = map.get(&(dll.to_string(), ordinal)) {
                return k.clone();
            }
        }
    }
    key.to_string()
}

fn read_u32_rva(m: &Mod, rva: i64) -> Option<u32> {
    if rva < 0 || rva > u32::MAX as i64 {
        return None;
    }
    let off = m.pe.rva_to_offset(rva as u32)?;
    let b = m.data.get(off..off + 4)?;
    Some(u32::from_le_bytes(b.try_into().unwrap()))
}

type IatMap = HashMap<i64, (String, Option<String>, Option<i64>)>;

fn import_iat_map(m: &Mod) -> IatMap {
    let mut out = HashMap::new();
    let Some(&(ir, _)) = m.pe.data_directories.get(1) else {
        return out;
    };
    if ir == 0 {
        return out;
    }
    let Some(mut pos) = m.pe.rva_to_offset(ir) else {
        return out;
    };
    let data = &m.data;
    let u32_at = |off: usize| -> u32 {
        u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
    };
    while pos + 20 <= data.len() {
        let ilt_rva = u32_at(pos) as i64;
        let name_rva = u32_at(pos + 12);
        let iat_rva = u32_at(pos + 16) as i64;
        pos += 20;
        if ilt_rva == 0 && iat_rva == 0 && name_rva == 0 {
            break;
        }
        let dll = match m.pe.read_cstring_at_rva(data, name_rva, 512) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let mut slot: i64 = 0;
        while slot < 100000 {
            let thunk = match read_u32_rva(m, ilt_rva + slot * 4) {
                Some(t) if t != 0 => t,
                _ => break,
            };
            if thunk & 0x8000_0000 != 0 {
                out.insert(
                    iat_rva + slot * 4,
                    (dll.to_lowercase(), None, Some((thunk & 0xFFFF) as i64)),
                );
            } else {
                let mut name = None;
                if let Some(off) = m.pe.rva_to_offset(thunk) {
                    if off + 2 <= data.len() {
                        let limit = (off + 258).min(data.len());
                        if let Some(p) = data[off + 2..limit]
                            .iter()
                            .position(|&b| b == 0)
                        {
                            let end = off + 2 + p;
                            if end > off + 2 {
                                name = Some(crate::pe::ascii_replace(
                                    &data[off + 2..end],
                                ));
                            }
                        }
                    }
                }
                out.insert(iat_rva + slot * 4, (dll.to_lowercase(), name, None));
            }
            slot += 1;
        }
    }
    out
}

fn resolve_iat_thunk_target(
    m: &Mod,
    trva: i64,
    iat: &IatMap,
) -> Option<(String, String)> {
    if trva < 0 || trva > u32::MAX as i64 {
        return None;
    }
    let off = m.pe.rva_to_offset(trva as u32)?;
    let end = (off + 16).min(m.data.len());
    if off > end {
        return None;
    }
    let insns = disasm_arm(
        &m.data[off..end],
        m.pe.image_base.wrapping_add(trva as u32),
    );
    if insns.len() < 2 {
        return None;
    }
    let s0 = format_operands(&insns[0]);
    let s1 = format_operands(&insns[1]);
    if base_mnemonic(&insns[0].mnemonic) != "ldr" || !s0.contains("[pc") {
        return None;
    }
    if base_mnemonic(&insns[1].mnemonic) != "ldr"
        || (s1 != "ip, [ip]" && s1 != "pc, [ip]")
    {
        return None;
    }
    // [pc] imm0 and post-index [pc], #imm read at trva+8;
    // register-offset [pc, rm] is not a literal (cycle 98).
    if s0.contains("[pc,") && !s0.contains("[pc, #") {
        return None;
    }
    let imm = if s0.contains("[pc],") {
        0
    } else {
        parse_imm(&s0).unwrap_or(0)
    };
    let val = read_u32_rva(m, trva + 8 + imm)?;
    let val_rva = val as i64 - m.pe.image_base as i64;
    let (dll, name, ordinal) = iat.get(&val_rva)?;
    let key = match name {
        Some(n) if !n.is_empty() => n.clone(),
        _ => match ordinal {
            Some(o) => format!("Ordinal_{o}"),
            None => "Ordinal_None".to_string(),
        },
    };
    Some((dll.clone(), key))
}

fn resolve_branch_target(
    results: &Results,
    inputs: &FwInputs,
    module: &str,
    target_va: i64,
) -> Option<(String, String, String)> {
    let m = mod_for_lower(inputs, &module.to_lowercase())?;
    for e in &m.pe.exports {
        if e.forwarder.is_some() {
            continue;
        }
        if m.pe.image_base as i64 + ((e.rva & !1) as i64) == (target_va & !1) {
            return Some((
                module.to_string(),
                export_key_of(e),
                "same-module-export".to_string(),
            ));
        }
    }
    let trva = (target_va - m.pe.image_base as i64) & !1;
    if trva < 0 || trva >= m.data.len() as i64 {
        return None;
    }
    let iat = import_iat_map(m);
    let (dll, key) = resolve_iat_thunk_target(m, trva, &iat)?;
    let key = resolve_ordinal_key(&dll, &key, &by_dll_ord(inputs));
    let tmod = results.by_lower().get(&dll)?.clone();
    if results.entry(&tmod, &key).is_none() {
        return None;
    }
    Some((tmod, key, "import-thunk".to_string()))
}

fn target_scan(inputs: &FwInputs, module: &str, target_va: i64) -> Option<OwnCode> {
    // Body re-scan from module bytes: owncode evidence, removed
    // when that source is masked (crate::loso).
    if crate::loso::masked(inputs.loso_mask, "owncode") {
        return None;
    }
    let m = mod_for_lower(inputs, &module.to_lowercase())?;
    let rva = (target_va - m.pe.image_base as i64) & !1;
    if rva < 0 || rva >= m.data.len() as i64 {
        return None;
    }
    let pd = parse_pdata(&m.pe, &m.data);
    let (end, thumb) = match pd.by_start.get(&(rva as u32)) {
        Some(ent) if ent.has_exact_end() => (ent.end_rva, ent.is_thumb()),
        _ => {
            let next = pd
                .by_start
                .keys()
                .find(|s| **s > rva as u32)
                .copied()
                .unwrap_or(rva as u32 + 512);
            (next, target_va & 1 != 0)
        }
    };
    if (end as i64) <= rva {
        return None;
    }
    Some(scan_function_owncode(
        &m.pe,
        &m.data,
        rva as u32,
        end,
        thumb,
    ))
}

fn pseudo_empty_return(obs: Option<&Json>) -> bool {
    let Some(obs) = obs else { return false };
    obs_str(obs, "verdict").as_deref() == Some("observed")
        && obs_ints(obs, "rbw_a").is_empty()
        && obs_ints(obs, "rbw_b").is_empty()
        && obs_ints(obs, "stack_a").is_empty()
        && obs_ints(obs, "stack_b").is_empty()
        && obs_str(obs, "exit_a").as_deref() == Some("returned")
        && obs_str(obs, "exit_b").as_deref() == Some("returned")
}

fn positive_argc_names(results: &Results) -> HashSet<String> {
    let mut names = HashSet::new();
    for (_, entries) in &results.modules {
        for (key, entry) in entries {
            if is_placeholder_proto(entry.prototype(), key) {
                continue;
            }
            if let Some(argc) = filed_argc_of(entry) {
                if argc != 0 {
                    names.insert(key.clone());
                }
            }
        }
    }
    names
}

fn is_slot_forward(own: Option<&OwnCode>, allow_aux: bool) -> bool {
    let Some(own) = own else { return false };
    if !(own.wrapper_shape == "none" || own.wrapper_shape.is_empty())
        || own.is_stub
        || !own.rbw_regs.is_empty()
        || own.indirect_call_target_origins != ["pc_literal_deref".to_string()]
    {
        return false;
    }
    let origins = &own.call_arg_origin;
    if origins.len() == 1 {
        return true;
    }
    if !allow_aux || origins.is_empty() {
        return false;
    }
    let slot: Vec<usize> = origins
        .iter()
        .enumerate()
        .filter(|(_, (t, _))| t.is_none())
        .map(|(i, _)| i)
        .collect();
    if slot.len() != 1 {
        return false;
    }
    let origin = &origins[slot[0]].1;
    let mut k = 0usize;
    while k < origin.len() && origin[k] == Some(k as u8) {
        k += 1;
    }
    if k == 0 || origin[k..].iter().any(|v| v.is_some()) {
        return false;
    }
    origins.iter().enumerate().all(|(i, (_, o))| {
        i == slot[0] || o.iter().all(|v| v.is_none())
    })
}

fn build_inferred_prototype(
    name: &str,
    argc: Option<i64>,
    types: &[String],
    ret: Option<String>,
) -> String {
    let ret = ret.unwrap_or_else(|| "None".to_string());
    match argc {
        None => format!("void *{name}(void);"),
        Some(0) => format!("{ret} {name}(void);"),
        Some(n) => {
            let params: Vec<String> = (0..n)
                .map(|i| {
                    format!(
                        "{} a{i}",
                        types.get(i as usize).map(|s| s.as_str()).unwrap_or("DWORD")
                    )
                })
                .collect();
            format!("{ret} {name}({});", params.join(", "))
        }
    }
}

fn internal_sites_by_target<'a>(
    inputs: &FwInputs<'a>,
) -> HashMap<(String, String), Vec<&'a CallSite>> {
    let ord = by_dll_ord(inputs);
    let mut out: HashMap<(String, String), Vec<&CallSite>> = HashMap::new();
    for cs in inputs.callsites {
        let dll = cs.target_dll.to_lowercase();
        let key = resolve_ordinal_key(&dll, &cs.target_key, &ord);
        out.entry((dll, key)).or_default().push(cs);
    }
    out
}

fn arg_map_has(map: &[(String, Json)], pos: &str) -> bool {
    map.iter().any(|(k, _)| k == pos)
}
fn arg_map_get<'a>(map: &'a [(String, Json)], pos: &str) -> Option<&'a Json> {
    map.iter().find(|(k, _)| k == pos).map(|(_, v)| v)
}
fn arg_type_fwd(map: &[(String, Json)], pos: &str) -> bool {
    match arg_map_get(map, pos) {
        Some(Json::Obj(fields)) => fields.iter().any(|(k, _)| k == "fwd"),
        _ => false,
    }
}

fn site_vetoes_correction(sites: &[&CallSite], derived: i64) -> bool {
    for s in sites {
        let Some(argc) = s.argc else { continue };
        if argc <= derived {
            continue;
        }
        for pos in derived..argc {
            let pos = pos.to_string();
            if arg_map_has(&s.arg_strong, &pos)
                || arg_map_has(&s.arg_consts, &pos)
                || arg_type_fwd(&s.arg_types, &pos)
            {
                return true;
            }
        }
    }
    false
}

fn ghidra_row<'a>(
    inputs: &FwInputs<'a>,
    module_lower: &str,
    key: &str,
) -> Option<&'a Json> {
    inputs
        .ghidra_argc?
        .get(module_lower)?
        .get(key)
}

fn real_body(own: Option<&OwnCode>) -> bool {
    match own {
        Some(o) => {
            !o.is_stub
                && !o.is_tailcall_alias
                && (o.wrapper_shape == "none" || o.wrapper_shape.is_empty())
                && o.rbw_regs.is_empty()
                && o.n_insns >= 8
        }
        None => false,
    }
}

fn parse_int_token(s: &str) -> Option<i64> {
    let s = s.trim().trim_start_matches('#');
    if let Some(rest) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(rest, 16).ok().map(|v| -v)
    } else if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn is_identifier(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

struct Snap {
    confidence: Option<String>,
    export_kind: Option<String>,
    proto: Option<String>,
    evidence: Vec<String>,
    filed: Option<i64>,
    usable: bool,
}

fn snap(results: &Results, module: &str, key: &str) -> Snap {
    let e = results.entry(module, key).unwrap();
    Snap {
        confidence: e.confidence().map(|s| s.to_string()),
        export_kind: e.get_str("export_kind").map(|s| s.to_string()),
        proto: e.prototype().map(|s| s.to_string()),
        evidence: e.evidence(),
        filed: filed_argc_of(e),
        usable: e.usable(),
    }
}

fn low_none(s: &Snap) -> bool {
    matches!(s.confidence.as_deref(), Some("low") | Some("none"))
        && s.export_kind.as_deref() != Some("data")
}

pub fn apply_tailcall_alias_import_transfer(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:tailcall-alias-import-transfer";
    const MECH: &str = "tailcall-alias-import-transfer";
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            let is_alias = own
                .map(|o| o.is_tailcall_alias || o.wrapper_shape == "tailcall-alias")
                .unwrap_or(false);
            if !is_alias {
                continue;
            }
            if own.and_then(|o| o.alias_argc).is_some() {
                continue;
            }
            let Some(target_va) = own.and_then(|o| o.alias_target_va) else {
                continue;
            };
            let Some((tmod, tkey, via)) =
                resolve_branch_target(results, inputs, &module, target_va)
            else {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("branch-target-unresolved")),
                    ("alias_target_va", Json::int(target_va)),
                ]));
                continue;
            };
            if via != "import-thunk" {
                continue;
            }
            let t = snap(results, &tmod, &tkey);
            let mut reason: Option<&str> = None;
            if !t.usable {
                reason = Some("import-target-not-usable");
            } else if t.filed.is_none() {
                reason = Some("import-target-argc-unparseable");
            } else if !is_placeholder_proto(s.proto.as_deref(), &key)
                && s.filed != t.filed
            {
                reason = Some("filed-argc-contradicts-target");
            } else if t.filed == Some(0) && agree_n(&s.evidence) != 0 {
                reason = Some("agree-sites-refute-zero");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            let new_proto = rename_prototype(
                t.proto.as_deref().unwrap_or(""),
                &tkey,
                &key,
            );
            if reason.is_none() && new_proto.is_none() {
                reason = Some("target-prototype-unrenamable");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("target_module", Json::str(&tmod)),
                    ("target_export", Json::str(&tkey)),
                    ("target_argc", jopt_i64(t.filed)),
                ]));
                continue;
            }
            let new_proto = new_proto.unwrap();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("target_module", Json::str(&tmod)),
                ("target_export", Json::str(&tkey)),
                ("target_argc", jopt_i64(t.filed)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_setup_tailcall_target_witness(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:setup-tailcall-target-witness";
    const MECH: &str = "setup-tailcall-target-witness";
    let detail = pseudo_map(inputs.pseudo_detail);
    let positive = positive_argc_names(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) || !is_placeholder_proto(s.proto.as_deref(), &key) {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            let target_va = own.and_then(|o| o.tail_b_target_va);
            let written: Vec<u8> = own
                .map(|o| o.tail_b_setup_written.clone())
                .unwrap_or_default();
            let Some(target_va) = target_va else { continue };
            if written.is_empty() {
                continue;
            }
            if own.map(|o| !o.rbw_regs.is_empty() || !o.live_at_call.is_empty())
                .unwrap_or(false)
            {
                continue;
            }
            let Some((tmod, tkey, via)) =
                resolve_branch_target(results, inputs, &module, target_va)
            else {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("branch-target-unresolved")),
                    ("tail_b_target_va", Json::int(target_va)),
                    ("setup_written", jarr_u8(&written)),
                ]));
                continue;
            };
            if tmod == module && tkey == key {
                continue;
            }
            let t = snap(results, &tmod, &tkey);
            let obs = detail.get(&(module.clone(), key.clone())).copied();
            let pseudo_empty = obs
                .map(|o| {
                    obs_str(o, "exit_a").as_deref() == Some("returned")
                        && obs_str(o, "exit_b").as_deref() == Some("returned")
                        && exact_prefix_obs(o, 0)
                })
                .unwrap_or(false);
            let written_set: HashSet<i64> =
                written.iter().map(|x| *x as i64).collect();
            let mut reason: Option<&str> = None;
            if !t.usable {
                reason = Some("branch-target-not-usable");
            } else if t.filed.is_none()
                || !(1..=4).contains(&t.filed.unwrap())
            {
                reason = Some("branch-target-argc-out-of-range");
            } else if !(0..t.filed.unwrap()).all(|i| written_set.contains(&i)) {
                reason = Some("setup-does-not-cover-target");
            } else if !pseudo_empty
                && !s
                    .evidence
                    .iter()
                    .any(|t| t == "layers:ghidra-analyzer:void-sig")
                && !own_zero_witness(inputs, &module.to_lowercase(), &key)
            {
                reason = Some("no-empty-consumption-witness");
            } else if agree_n(&s.evidence) != 0 {
                reason = Some("agree-sites-refute-zero");
            } else if positive.contains(&key) {
                reason = Some("same-name-argc-positive");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("target_module", Json::str(&tmod)),
                    ("target_export", Json::str(&tkey)),
                    ("target_argc", jopt_i64(t.filed)),
                    ("via", Json::str(&via)),
                    ("setup_written", jarr_u8(&written)),
                ]));
                continue;
            }
            let ret = if s.evidence.iter().any(|t| t == "owncode:no-retval") {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("target_module", Json::str(&tmod)),
                ("target_export", Json::str(&tkey)),
                ("target_argc", jopt_i64(t.filed)),
                ("via", Json::str(&via)),
                ("setup_written", jarr_u8(&written)),
                ("pseudo_empty", Json::Bool(pseudo_empty)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_split_internal_callee_pseudo(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:split-internal-callee-pseudo";
    const MECH: &str = "split-internal-callee-pseudo";
    let detail = pseudo_map(inputs.pseudo_detail);
    let sites_map = internal_sites_by_target(inputs);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if s.confidence.as_deref() != Some("low")
                || s.export_kind.as_deref() == Some("data")
            {
                continue;
            }
            if tag_n(&s.evidence, "callsites:", "-split") == 0 {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            let Some(ic) = own.and_then(|o| o.internal_callee.as_ref()) else {
                continue;
            };
            if !matches!(ic, Json::Obj(_)) {
                continue;
            }
            let Some(filed) = s.filed else { continue };
            let Some(k) = ic.get("wrapper_argc").and_then(|v| v.as_i64()) else {
                continue;
            };
            if k <= filed {
                continue;
            }
            let obs = detail.get(&(module.clone(), key.clone())).copied();
            let empty: Vec<&CallSite> = Vec::new();
            let sites = sites_map
                .get(&(module.to_lowercase(), key.clone()))
                .unwrap_or(&empty);
            let pos = (k - 1).to_string();
            let top_deliberate = sites.iter().any(|site| {
                site.argc == Some(k)
                    && (arg_map_has(&site.arg_strong, &pos)
                        || arg_map_has(&site.arg_consts, &pos)
                        || arg_type_fwd(&site.arg_types, &pos))
            });
            let ic_truthy = |f: &str| {
                ic.get(f).map(|v| json_truthy(v)).unwrap_or(false)
            };
            let mut reason: Option<&str> = None;
            if ic_truthy("callee_argc_stack")
                || ic_truthy("created_stack")
                || ic_truthy("forwarded_stack")
            {
                reason = Some("stack-derivation");
            } else if matches!(ic.get("target_key"), Some(v) if !matches!(v, Json::Null))
                || ic.get("callee_shape").and_then(|v| v.as_str()) != Some("none")
            {
                reason = Some("callee-anchor-not-internal-real");
            } else if obs.is_none() {
                reason = Some("no-pseudo-observation");
            } else if obs_str(obs.unwrap(), "exit_a").as_deref() != Some("returned")
                || obs_str(obs.unwrap(), "exit_b").as_deref() != Some("returned")
            {
                reason = Some("variant-not-returned");
            } else if !exact_prefix_obs(obs.unwrap(), k) {
                reason = Some("executed-prefix-not-derived");
            } else if !top_deliberate {
                reason = Some("no-deliberate-top-site-vote");
            } else if site_vetoes_correction(sites, k) {
                reason = Some("site-vetoes-derived");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &["split"]) {
                reason = Some("block-tag");
            }
            let site_argcs = Json::Arr(
                sites.iter().map(|site| jopt_i64(site.argc)).collect(),
            );
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("filed_argc", Json::int(filed)),
                    ("derived_argc", Json::int(k)),
                    ("site_argcs", site_argcs),
                ]));
                continue;
            }
            let (ret, types, _) = parse_prototype(
                s.proto.as_deref().unwrap_or("").trim_end_matches(';'),
            );
            let new_types: Vec<String> = (0..k)
                .map(|i| {
                    types
                        .get(i as usize)
                        .cloned()
                        .unwrap_or_else(|| "DWORD".to_string())
                })
                .collect();
            let new_proto =
                build_inferred_prototype(&key, Some(k), &new_types, ret);
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("filed_argc", Json::int(filed)),
                ("derived_argc", Json::int(k)),
                ("site_argcs", site_argcs),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_stub_jumpthrough_import_transfer(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:stub-jumpthrough-import-transfer";
    const MECH: &str = "stub-jumpthrough-import-transfer";
    let by_lower = results.by_lower();
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            let jt = own.map(|o| &o.jumpthrough_targets);
            if jt.map(|v| v.len()).unwrap_or(0) != 1 {
                continue;
            }
            if own.map(|o| o.call_targets.len()).unwrap_or(0) != 1 {
                continue;
            }
            let origins = own.map(|o| &o.call_arg_origin);
            if origins.map(|v| v.len()).unwrap_or(0) != 1
                || origins.unwrap()[0].1
                    != vec![Some(0), Some(1), Some(2), Some(3)]
            {
                continue;
            }
            if own.map(|o| !o.rbw_regs.is_empty()).unwrap_or(false) {
                continue;
            }
            let (_, tmod_name, tkey) = &jt.unwrap()[0];
            let Some(tmod) = by_lower.get(&tmod_name.to_lowercase()).cloned()
            else {
                continue;
            };
            if results.entry(&tmod, tkey).is_none() {
                continue;
            }
            if tmod == module && tkey == &key {
                continue;
            }
            let t = snap(results, &tmod, tkey);
            let mut reason: Option<&str> = None;
            if !t.usable {
                reason = Some("import-target-not-usable");
            } else if t.filed.is_none() {
                reason = Some("import-target-argc-unparseable");
            } else if !is_placeholder_proto(s.proto.as_deref(), &key)
                && s.filed != t.filed
            {
                reason = Some("filed-argc-contradicts-target");
            } else if t.filed.unwrap() > 0 && noargc_n(&s.evidence) != 0 {
                reason = Some("noargc-sites-refute");
            } else if t.filed == Some(0) && agree_n(&s.evidence) != 0 {
                reason = Some("agree-sites-refute-zero");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            let new_proto =
                rename_prototype(t.proto.as_deref().unwrap_or(""), tkey, &key);
            if reason.is_none() && new_proto.is_none() {
                reason = Some("target-prototype-unrenamable");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("target_module", Json::str(&tmod)),
                    ("target_export", Json::str(tkey)),
                    ("target_argc", jopt_i64(t.filed)),
                ]));
                continue;
            }
            let new_proto = new_proto.unwrap();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("target_module", Json::str(&tmod)),
                ("target_export", Json::str(tkey)),
                ("target_argc", jopt_i64(t.filed)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

fn ghidra_zero_rule(
    results: &mut Results,
    inputs: &FwInputs,
    mech: &str,
    tag: &str,
    sig_source: &str,
    cycle: bool,
) -> RuleOut {
    let detail = pseudo_map(inputs.pseudo_detail);
    let positive = positive_argc_names(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) || !is_placeholder_proto(s.proto.as_deref(), &key) {
                continue;
            }
            // Own-signature gate: the void-sig tag (full-mode
            // ANALYSIS/IMPORTED zero signature) is replaced by
            // targeted argc_used == 0 plus an empty owncode
            // read-before-write set, checked below.
            let own_gate = cycle && crate::layers_agree::own_sig_gate_enabled();
            if cycle
                && !own_gate
                && !s
                    .evidence
                    .iter()
                    .any(|t| t == "layers:ghidra-analyzer:void-sig")
            {
                continue;
            }
            if agree_n(&s.evidence) != 0
                || blocked_excl(&s.evidence, &[])
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            if !real_body(own) {
                continue;
            }
            if cycle {
                if is_slot_forward(own, true) {
                    continue;
                }
                let obs = detail.get(&(module.clone(), key.clone())).copied();
                let ok = obs
                    .map(|o| {
                        obs_str(o, "verdict").as_deref() == Some("observed")
                            && obs_ints(o, "rbw_a").is_empty()
                            && obs_ints(o, "rbw_b").is_empty()
                            && obs_ints(o, "stack_a").is_empty()
                            && obs_ints(o, "stack_b").is_empty()
                            && obs_str(o, "exit_a").as_deref() == Some("cycle")
                            && obs_str(o, "exit_b").as_deref() == Some("cycle")
                    })
                    .unwrap_or(false);
                if !ok {
                    continue;
                }
            } else if !pseudo_empty_return(
                detail.get(&(module.clone(), key.clone())).copied(),
            ) {
                continue;
            }
            let Some(g) = ghidra_row(inputs, &mlow, &key) else {
                continue;
            };
            if own_gate && own.map(|o| !o.rbw_regs.is_empty()).unwrap_or(true) {
                continue;
            }
            if !matches!(g, Json::Obj(_))
                || (!own_gate
                    && g.get("sig_source").and_then(|v| v.as_str()) != Some(sig_source))
                || (own_gate
                    && !matches!(
                        g.get("sig_source").and_then(|v| v.as_str()),
                        Some("DEFAULT") | Some("ANALYSIS")
                    ))
                || g.get("argc_used").and_then(|v| v.as_i64()) != Some(0)
                || !g.get("decompile_ok").map(|v| json_truthy(v)).unwrap_or(false)
                || g.get("body_size").and_then(|v| v.as_i64()).unwrap_or(0) < 16
            {
                continue;
            }
            if !cycle && is_slot_forward(own, true) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mech)),
                    ("reason", Json::str("single-indirect-forward")),
                ]));
                continue;
            }
            if positive.contains(&key) {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(mech)),
                    ("reason", Json::str("same-name-argc-positive")),
                ]));
                continue;
            }
            let ret = if s.evidence.iter().any(|t| t == "owncode:no-retval") {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mech)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                (
                    "ghidra_mode",
                    g.get("ghidra_mode").cloned().unwrap_or(Json::Null),
                ),
                (
                    "ghidra_body_size",
                    g.get("body_size").cloned().unwrap_or(Json::Null),
                ),
            ]));
            promote_medium(results, &module, &key, s.evidence, tag, Some(new_proto));
        }
    }
    let stats = stats_for(mech, &changes, &held);
    (changes, held, stats)
}

pub fn apply_placeholder_targeted_ghidra_zero(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    ghidra_zero_rule(
        results,
        inputs,
        "placeholder-targeted-ghidra-zero",
        "layers:final-witness:placeholder-targeted-ghidra-zero",
        "DEFAULT",
        false,
    )
}

pub fn apply_placeholder_cycle_ghidra_zero(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    ghidra_zero_rule(
        results,
        inputs,
        "placeholder-cycle-ghidra-zero",
        "layers:final-witness:placeholder-cycle-ghidra-zero",
        "ANALYSIS",
        true,
    )
}

fn donor_of(
    results: &Results,
    suffix: &str,
    exclude_mod: &str,
) -> Vec<(String, Option<String>, Option<i64>)> {
    let mut hits = Vec::new();
    for m2 in sorted_modules(results) {
        if m2 == exclude_mod {
            continue;
        }
        if results.entry(&m2, suffix).is_none() {
            continue;
        }
        let e = snap(results, &m2, suffix);
        if e.export_kind.as_deref() == Some("data") || !e.usable {
            continue;
        }
        hits.push((m2, e.proto, e.filed));
    }
    hits
}

pub fn apply_forwarding_family_donor(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:forwarding-family-donor";
    const MECH: &str = "forwarding-family-donor";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) {
                continue;
            }
            let Some((prefix, suffix)) = key.split_once('_') else {
                continue;
            };
            if prefix.is_empty() || suffix.is_empty() {
                continue;
            }
            let (prefix, suffix) = (prefix.to_string(), suffix.to_string());
            if !is_slot_forward(own_of(inputs, &module, &key), true) {
                continue;
            }
            if !pseudo_empty_return(
                detail.get(&(module.clone(), key.clone())).copied(),
            ) {
                continue;
            }
            let donors = donor_of(results, &suffix, &module);
            let donor_argcs: BTreeSet<i64> =
                donors.iter().filter_map(|(_, _, a)| *a).collect();
            if donor_argcs.len() != 1 {
                if !donors.is_empty() {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str(MECH)),
                        ("reason", Json::str("donors-disagree-or-unusable")),
                        (
                            "donor_argcs",
                            jarr_i64(&donor_argcs.iter().copied().collect::<Vec<_>>()),
                        ),
                    ]));
                }
                continue;
            }
            let (donor_mod, donor_proto, donor_argc) = donors[0].clone();
            let Some(donor_argc) = donor_argc.filter(|a| *a != 0) else {
                continue;
            };
            let mut match_n = 0i64;
            let mut contradict = 0i64;
            for sib_key in sorted_keys(results, &module) {
                if sib_key == key {
                    continue;
                }
                let Some((sib_prefix, sib_suffix)) = sib_key.split_once('_')
                else {
                    continue;
                };
                if sib_prefix != prefix {
                    continue;
                }
                let sib = snap(results, &module, &sib_key);
                if !sib.usable {
                    continue;
                }
                if !is_slot_forward(own_of(inputs, &module, &sib_key), false) {
                    continue;
                }
                let sib_donors = donor_of(results, sib_suffix, &module);
                let sib_argcs: BTreeSet<i64> =
                    sib_donors.iter().filter_map(|(_, _, a)| *a).collect();
                if sib_argcs.len() != 1 {
                    continue;
                }
                if sib.filed == sib_argcs.iter().next().copied() {
                    match_n += 1;
                } else {
                    contradict += 1;
                }
            }
            if match_n < 3 || contradict != 0 {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("family-calibration-below-bar")),
                    ("family_match", Json::int(match_n)),
                    ("family_contradict", Json::int(contradict)),
                    ("donor_module", Json::str(&donor_mod)),
                    ("donor_argc", Json::int(donor_argc)),
                ]));
                continue;
            }
            let placeholder = is_placeholder_proto(s.proto.as_deref(), &key);
            let mut reason: Option<&str> = None;
            if !placeholder && s.filed != Some(donor_argc) {
                reason = Some("filed-argc-contradicts-donor");
            } else if placeholder && agree_n(&s.evidence) != 0 {
                reason = Some("agree-sites-refute-placeholder");
            } else if noargc_n(&s.evidence) != 0 {
                reason = Some("noargc-sites-refute");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            let new_proto = rename_prototype(
                donor_proto.as_deref().unwrap_or(""),
                &suffix,
                &key,
            );
            if reason.is_none() && new_proto.is_none() {
                reason = Some("donor-prototype-unrenamable");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("donor_module", Json::str(&donor_mod)),
                    ("donor_argc", Json::int(donor_argc)),
                    ("family_match", Json::int(match_n)),
                ]));
                continue;
            }
            let new_proto = new_proto.unwrap();
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("donor_module", Json::str(&donor_mod)),
                ("donor_export", Json::str(&suffix)),
                ("donor_argc", Json::int(donor_argc)),
                ("family_match", Json::int(match_n)),
                ("family_contradict", Json::int(contradict)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_jump_entry_alias(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:jump-entry-alias";
    const MECH: &str = "jump-entry-alias";
    let detail = pseudo_map(inputs.pseudo_detail);
    let mut export_rva: HashMap<(String, String), i64> = HashMap::new();
    for m in dedup_mods_sorted(inputs) {
        for e in &m.pe.exports {
            export_rva.insert(
                (m.name.to_lowercase(), export_key_of(e)),
                e.rva as i64,
            );
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        let Some(m) = mod_for_lower(inputs, &mlow) else {
            continue;
        };
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) || !is_placeholder_proto(s.proto.as_deref(), &key) {
                continue;
            }
            let Some(&rva) = export_rva.get(&(mlow.clone(), key.clone()))
            else {
                continue;
            };
            if rva & 1 != 0 {
                continue;
            }
            let Some(off) = m.pe.rva_to_offset(rva as u32) else {
                continue;
            };
            let end = (off + 8).min(m.data.len());
            if off > end {
                continue;
            }
            let insns = disasm_arm(
                &m.data[off..end],
                m.pe.image_base.wrapping_add(rva as u32),
            );
            if insns.len() < 2
                || insns[0].mnemonic != "bl"
                || insns[1].mnemonic != "mov"
                || format_operands(&insns[1]).trim() != "pc, #0"
            {
                continue;
            }
            let Some(target_va) =
                parse_int_token(&format_operands(&insns[0]))
            else {
                continue;
            };
            if !(m.pe.image_base as i64 <= target_va
                && target_va < m.pe.image_base as i64 + m.data.len() as i64)
            {
                continue;
            }
            let Some(tgt) = target_scan(inputs, &module, target_va) else {
                continue;
            };
            let mut rbw: Vec<i64> =
                tgt.rbw_regs.iter().map(|x| *x as i64).collect();
            rbw.sort();
            let k = rbw.len() as i64;
            let obs = detail.get(&(module.clone(), key.clone())).copied();
            let g = ghidra_row(inputs, &mlow, &key);
            let mut reason: Option<&str> = None;
            if k < 1 || rbw != (0..k).collect::<Vec<_>>() || tgt.argc_stack != 0 {
                reason = Some("target-rbw-not-exact-prefix");
            } else if obs.is_none()
                || obs_ints(obs.unwrap(), "rbw_a") != rbw
                || obs_ints(obs.unwrap(), "rbw_b") != rbw
                || !obs_ints(obs.unwrap(), "stack_a").is_empty()
                || !obs_ints(obs.unwrap(), "stack_b").is_empty()
            {
                reason = Some("executed-prefix-disagrees");
            } else if !matches!(g, Some(Json::Obj(_)))
                || !matches!(
                    g.unwrap().get("sig_source").and_then(|v| v.as_str()),
                    Some("DEFAULT") | Some("ANALYSIS")
                )
                || match g.unwrap().get("argc_used").and_then(|v| v.as_i64()) {
                    // Own-signature gate: the targeted decompiler
                    // cannot see arguments passed through to the
                    // branch target, so its used count is a lower
                    // bound here; the exact-prefix witnesses are
                    // target rbw + pseudo execution (checked
                    // above).  Veto only if it sees an argument
                    // at or beyond k.
                    Some(u) if crate::layers_agree::own_sig_gate_enabled() => u > k,
                    Some(u) => u != k,
                    None => true,
                }
            {
                reason = Some("ghidra-used-disagrees");
            } else if agree_n(&s.evidence) != 0 || noargc_n(&s.evidence) != 0 {
                reason = Some("sites-refute");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("target_rbw", jarr_i64(&rbw)),
                ]));
                continue;
            }
            let args: Vec<String> =
                (0..k).map(|i| format!("DWORD a{i}")).collect();
            let new_proto = format!("DWORD {key}({});", args.join(", "));
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("target_va", Json::int(target_va)),
                ("argc", Json::int(k)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_alias_target_zero(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:alias-target-zero";
    const MECH: &str = "alias-target-zero";
    let detail = pseudo_map(inputs.pseudo_detail);
    let positive = positive_argc_names(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) || !is_placeholder_proto(s.proto.as_deref(), &key) {
                continue;
            }
            let own = own_of(inputs, &module, &key);
            let is_alias = own
                .map(|o| o.is_tailcall_alias || o.wrapper_shape == "tailcall-alias")
                .unwrap_or(false);
            let (target_va, shape) = if is_alias {
                (own.and_then(|o| o.alias_target_va), "tailcall-alias")
            } else {
                let ok = own
                    .map(|o| {
                        o.is_stub
                            && o.call_targets.len() == 1
                            && o.call_arg_origin.len() == 1
                            && o.call_arg_origin[0].1
                                == vec![Some(0), Some(1), Some(2), Some(3)]
                            && o.rbw_regs.is_empty()
                            && o.jumpthrough_targets.is_empty()
                    })
                    .unwrap_or(false);
                if !ok {
                    continue;
                }
                (
                    own.map(|o| o.call_targets[0]),
                    "call-wrapper-stub",
                )
            };
            let Some(target_va) = target_va else { continue };
            if !pseudo_empty_return(
                detail.get(&(module.clone(), key.clone())).copied(),
            ) {
                continue;
            }
            let Some(tgt) = target_scan(inputs, &module, target_va) else {
                continue;
            };
            let mut reason: Option<&str> = None;
            if !tgt.rbw_regs.is_empty() || tgt.argc_stack != 0 {
                reason = Some("target-reads-arguments");
            } else if tgt.n_insns < 8
                || !tgt.saw_return
                || tgt.is_thunk
                || tgt.is_tailcall_alias
                || tgt.wrapper_shape == "thunk"
                || tgt.wrapper_shape == "tailcall-alias"
            {
                reason = Some("target-not-real-body");
            } else if agree_n(&s.evidence) != 0 {
                reason = Some("agree-sites-refute-zero");
            } else if positive.contains(&key) {
                reason = Some("same-name-argc-positive");
            } else if stream_entry_verb(&key).is_some() {
                reason = Some("stream-verb");
            } else if blocked_excl(&s.evidence, &[]) {
                reason = Some("block-tag");
            }
            if let Some(reason) = reason {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str(reason)),
                    ("shape", Json::str(shape)),
                    ("target_n_insns", Json::int(tgt.n_insns as i64)),
                    ("target_rbw", jarr_u8(&tgt.rbw_regs)),
                ]));
                continue;
            }
            let ret = if s.evidence.iter().any(|t| t == "owncode:no-retval")
                || !tgt.returns_value
            {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void);");
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("shape", Json::str(shape)),
                ("target_va", Json::int(target_va)),
                ("target_n_insns", Json::int(tgt.n_insns as i64)),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, Some(new_proto));
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

// ---------------------------------------------------------------------------
// BK6 GPA slot calls / wrappers + callsite-setup window classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TextInsn {
    addr: i64,
    mn: String,
    op: String,
}

fn exec_insns(m: &Mod) -> Vec<TextInsn> {
    let mut out = Vec::new();
    for s in &m.pe.sections {
        if s.characteristics & 0x2000_0000 == 0 || s.raw_size == 0 {
            continue;
        }
        let start = s.raw_offset as usize;
        if start >= m.data.len() {
            continue;
        }
        let end = (start + s.raw_size as usize).min(m.data.len());
        let base = m.pe.image_base.wrapping_add(s.virtual_address);
        for ins in disasm_arm(&m.data[start..end], base) {
            out.push(TextInsn {
                addr: ins.addr as i64,
                mn: ins.mnemonic.clone(),
                op: format_operands(&ins),
            });
        }
    }
    out
}


// Per-module derivation caches. GPA slot search runs once per
// candidate export over every module; without these, each candidate
// re-disassembles needle-bearing modules and rescans all module
// bytes for the UTF-16LE export name (all-low stress input made
// that minutes-scale). Keyed by module byte identity within the
// process; a run analyses one image.
type ModKey = (usize, usize, u32);
fn mod_key(m: &Mod) -> ModKey {
    (m.data.as_ptr() as usize, m.data.len(), m.pe.image_base)
}
thread_local! {
    static EXEC_CACHE: std::cell::RefCell<HashMap<ModKey, std::rc::Rc<Vec<TextInsn>>>> =
        std::cell::RefCell::new(HashMap::new());
    static WIDE_CACHE: std::cell::RefCell<HashMap<ModKey, std::rc::Rc<HashSet<String>>>> =
        std::cell::RefCell::new(HashMap::new());
    static IAT_CACHE: std::cell::RefCell<HashMap<ModKey, std::rc::Rc<IatMap>>> =
        std::cell::RefCell::new(HashMap::new());
    static ORDNAME_CACHE: std::cell::RefCell<
        HashMap<(usize, usize), std::rc::Rc<HashMap<(String, i64), String>>>,
    > = std::cell::RefCell::new(HashMap::new());
}

fn exec_insns_cached(m: &Mod) -> std::rc::Rc<Vec<TextInsn>> {
    let k = mod_key(m);
    if let Some(v) = EXEC_CACHE.with(|c| c.borrow().get(&k).cloned()) {
        return v;
    }
    let v = std::rc::Rc::new(exec_insns(m));
    EXEC_CACHE.with(|c| c.borrow_mut().insert(k, v.clone()));
    v
}

fn import_iat_map_cached(m: &Mod) -> std::rc::Rc<IatMap> {
    let k = mod_key(m);
    if let Some(v) = IAT_CACHE.with(|c| c.borrow().get(&k).cloned()) {
        return v;
    }
    let v = std::rc::Rc::new(import_iat_map(m));
    IAT_CACHE.with(|c| c.borrow_mut().insert(k, v.clone()));
    v
}

/// All suffixes of maximal printable UTF-16LE runs (both parities).
/// A GPA slot requires `wstr(literal) == export_name` exactly, i.e.
/// the name occurs as a NUL-terminated wide string; that is exactly
/// a suffix of a maximal printable run, so membership here is a
/// sound pre-filter for the byte-substring needle search.
fn wide_suffixes(m: &Mod) -> std::rc::Rc<HashSet<String>> {
    let k = mod_key(m);
    if let Some(v) = WIDE_CACHE.with(|c| c.borrow().get(&k).cloned()) {
        return v;
    }
    let mut set = HashSet::new();
    for parity in 0..2usize {
        let mut run: Vec<u8> = Vec::new();
        let mut i = parity;
        while i + 1 < m.data.len() {
            let (lo, hi) = (m.data[i], m.data[i + 1]);
            if hi == 0 && (32..127).contains(&lo) {
                run.push(lo);
            } else {
                if run.len() >= 2 {
                    for start in 0..run.len() {
                        if let Ok(s) = std::str::from_utf8(&run[start..]) {
                            set.insert(s.to_string());
                        }
                    }
                }
                run.clear();
            }
            i += 2;
        }
        if run.len() >= 2 {
            for start in 0..run.len() {
                if let Ok(s) = std::str::from_utf8(&run[start..]) {
                    set.insert(s.to_string());
                }
            }
        }
    }
    let v = std::rc::Rc::new(set);
    WIDE_CACHE.with(|c| c.borrow_mut().insert(k, v.clone()));
    v
}

fn ordname_cached(
    inputs: &FwInputs,
) -> std::rc::Rc<HashMap<(String, i64), String>> {
    let k = (inputs.mods.as_ptr() as usize, inputs.mods.len());
    if let Some(v) = ORDNAME_CACHE.with(|c| c.borrow().get(&k).cloned()) {
        return v;
    }
    let mut ordname: HashMap<(String, i64), String> = HashMap::new();
    for m in dedup_mods_sorted(inputs) {
        for e in &m.pe.exports {
            if let Some(name) = &e.name {
                ordname.insert((m.name.to_lowercase(), e.ordinal as i64), name.clone());
            }
        }
    }
    let v = std::rc::Rc::new(ordname);
    ORDNAME_CACHE.with(|c| c.borrow_mut().insert(k, v.clone()));
    v
}

fn parse_imm_lower(s: &str) -> Option<i64> {
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if let Some(hex) = rest.strip_prefix("0x") {
        if hex.is_empty()
            || !hex
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
            return None;
        }
        i64::from_str_radix(hex, 16).ok()?
    } else {
        if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        rest.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

fn reg_token(s: &str) -> Option<(String, usize)> {
    for name in ["sb", "sl", "fp", "ip", "lr", "pc", "sp"] {
        if s.starts_with(name) {
            return Some((name.to_string(), name.len()));
        }
    }
    if s.starts_with('r') {
        let end = 1 + s[1..].chars().take_while(|c| c.is_ascii_digit()).count();
        if end > 1 {
            return Some((s[..end].to_string(), end));
        }
    }
    None
}

/// `REG, [REG2]` / `REG, [REG2, #imm]` prefix match; returns
/// (reg, reg2, imm, bytes consumed through `]`).
fn match_reg_bracket(op: &str) -> Option<(String, String, i64, usize)> {
    let (r1, n1) = reg_token(op)?;
    let rest = op[n1..].strip_prefix(", [")?;
    let (r2, n2) = reg_token(rest)?;
    let after = &rest[n2..];
    if let Some(tail) = after.strip_prefix(']') {
        let consumed = op.len() - tail.len();
        return Some((r1, r2, 0, consumed));
    }
    let imm_part = after.strip_prefix(", #")?;
    let close = imm_part.find(']')?;
    let imm = parse_imm_lower(&imm_part[..close])?;
    let consumed = op.len() - (imm_part.len() - close - 1);
    Some((r1, r2, imm, consumed))
}

fn match_store_sp(op: &str) -> Option<(String, i64)> {
    let (r1, r2, imm, consumed) = match_reg_bracket(op.trim())?;
    if r2 != "sp" || consumed != op.trim().len() {
        return None;
    }
    Some((r1, imm))
}

fn litval(m: &Mod, ins: &TextInsn) -> Option<i64> {
    // [pc] with no #imm is offset 0 (cycle 98).
    if ins.op.contains("[pc]") {
        return read_u32_rva(m, ins.addr - m.pe.image_base as i64 + 8)
            .map(|v| v as i64);
    }
    let start = ins.op.find("[pc, #")? + "[pc, #".len();
    let rest = &ins.op[start..];
    let close = rest.find(']')?;
    let imm = parse_imm_lower(&rest[..close])?;
    read_u32_rva(m, ins.addr - m.pe.image_base as i64 + 8 + imm)
        .map(|v| v as i64)
}

fn wstr(m: &Mod, va: Option<i64>) -> Option<String> {
    let va = va?;
    let rva = va - m.pe.image_base as i64;
    if rva < 0 || rva > u32::MAX as i64 {
        return None;
    }
    let off = m.pe.rva_to_offset(rva as u32)?;
    let limit = (off + 158).min(m.data.len().saturating_sub(1));
    let mut end = None;
    let mut i = off;
    while i < limit {
        if m.data[i] == 0 && m.data[i + 1] == 0 {
            end = Some(i);
            break;
        }
        i += 1;
    }
    let end = end?;
    let bytes = &m.data[off..end + 1];
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut s = String::new();
    for pair in bytes.chunks_exact(2) {
        let c = u16::from_le_bytes([pair[0], pair[1]]) as u32;
        if !(32..127).contains(&c) {
            return None;
        }
        s.push(char::from_u32(c)?);
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn is_barrier(ins: &TextInsn) -> bool {
    let mn = ins.mn.as_str();
    if mn == "data" || mn == ".byte" {
        return true;
    }
    if mn.starts_with("bl") || mn.starts_with("bx") {
        return true;
    }
    if mn == "b" {
        return true;
    }
    if mn == "pop" && ins.op.contains("pc") {
        return true;
    }
    if mn.starts_with("ldm") && ins.op.contains("pc") {
        return true;
    }
    if mn == "mov" && ins.op.contains("lr, pc") {
        return true;
    }
    if mn.starts_with("mov") && ins.op.trim() == "pc, lr" {
        return true;
    }
    false
}

fn is_prologue(ins: &TextInsn) -> bool {
    let mn = ins.mn.as_str();
    if mn == "push" || mn == "stmdb" || mn == "stmfd" {
        if mn != "push" && !ins.op.contains("sp!") {
            return false;
        }
        let Some(open) = ins.op.find('{') else {
            return false;
        };
        let Some(close) = ins.op[open..].find('}') else {
            return false;
        };
        for reg in ins.op[open + 1..open + close].split(',') {
            let reg = reg.trim();
            if reg == "lr" || reg.ends_with("-lr") {
                return true;
            }
        }
        return false;
    }
    mn == "str" && ins.op.trim() == "lr, [sp, #-4]!"
}

fn build_window(ins: &[TextInsn], call_idx: usize, max_back: usize) -> Vec<TextInsn> {
    let mut win = Vec::new();
    let lo = call_idx.saturating_sub(max_back);
    let mut k = call_idx;
    while k > lo {
        k -= 1;
        let pins = &ins[k];
        if is_barrier(pins) {
            break;
        }
        win.push(pins.clone());
        if is_prologue(pins) || win.len() >= max_back {
            break;
        }
    }
    win.reverse();
    win
}

/// (dead-at-call r0-r3 register names, stack store offsets)
fn classify_window(window: &[TextInsn]) -> (Vec<String>, Vec<i64>) {
    let mut writes: BTreeMap<u8, Vec<i64>> = BTreeMap::new();
    let mut uses: BTreeMap<u8, Vec<i64>> = BTreeMap::new();
    let mut stack = Vec::new();
    for ins in window {
        if ins.mn == "str" && ins.op.contains("[sp") {
            // _SP_STORE_RE: \[sp(?:,\s*#(-?\d+))?\]
            if let Some(pos) = ins.op.find("[sp") {
                let rest = &ins.op[pos + 3..];
                let off = if rest.starts_with(']') {
                    Some(0)
                } else if let Some(r) = rest.strip_prefix(", #") {
                    let r = r.trim_start();
                    let end = r
                        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                        .unwrap_or(r.len());
                    if r[end..].starts_with(']') {
                        r[..end].parse::<i64>().ok()
                    } else {
                        None
                    }
                } else if let Some(r) = rest.strip_prefix(",#") {
                    let end = r
                        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                        .unwrap_or(r.len());
                    if r[end..].starts_with(']') {
                        r[..end].parse::<i64>().ok()
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(off) = off {
                    stack.push(off);
                }
            }
        }
        for r in dest_regs(&ins.mn, &ins.op) {
            writes.entry(r).or_default().push(ins.addr);
        }
        for r in read_regs(&ins.mn, &ins.op) {
            uses.entry(r).or_default().push(ins.addr);
        }
    }
    let mut dead = Vec::new();
    for (reg, ws) in &writes {
        let last = *ws.last().unwrap();
        let used_after = uses
            .get(reg)
            .map(|us| us.iter().any(|u| *u > last))
            .unwrap_or(false);
        if !used_after {
            dead.push(format!("r{reg}"));
        }
    }
    (dead, stack)
}

struct GpaCaller<'a> {
    caller: String,
    m: &'a Mod,
    ins: std::rc::Rc<Vec<TextInsn>>,
    slots: Vec<(i64, i64)>,
}

fn gpa_callers<'a>(
    inputs: &FwInputs<'a>,
    dll_name: &str,
    export_name: &str,
) -> Vec<GpaCaller<'a>> {
    let ordname = ordname_cached(inputs);
    let mut out = Vec::new();
    for m in dedup_mods_sorted(inputs) {
        if export_name.is_empty() || !wide_suffixes(m).contains(export_name) {
            continue;
        }
        let ins = exec_insns_cached(m);
        let iat = import_iat_map_cached(m);
        let resolve_stub = |tgt: i64| -> Option<(String, String)> {
            let hit = resolve_iat_thunk_target(
                m,
                tgt - m.pe.image_base as i64,
                &iat,
            )?;
            if let Some(rest) = hit.1.strip_prefix("Ordinal_") {
                if let Ok(ord) = rest.parse::<i64>() {
                    let key = ordname
                        .get(&(hit.0.to_lowercase(), ord))
                        .cloned()
                        .unwrap_or_else(|| hit.1.clone());
                    return Some((hit.0, key));
                }
            }
            Some(hit)
        };
        let mut slots: Vec<(i64, i64)> = Vec::new();
        let mut dll: Option<String> = None;
        for idx in 0..ins.len() {
            let i = &ins[idx];
            if i.mn == "ldr" && i.op.starts_with("r0, [pc") {
                if let Some(s) = wstr(m, litval(m, i)) {
                    if s.to_lowercase().ends_with(".dll") {
                        dll = Some(s);
                    }
                }
            }
            if i.mn == "ldr" && i.op.starts_with("r1, [pc") {
                let s = wstr(m, litval(m, i));
                if s.as_deref() != Some(export_name) {
                    continue;
                }
                match &dll {
                    Some(d) if d.to_lowercase() == dll_name.to_lowercase() => {}
                    _ => continue,
                }
                for j in idx + 1..(idx + 4).min(ins.len()) {
                    if ins[j].mn != "bl" {
                        continue;
                    }
                    let Some(tgt) = parse_int_token(&ins[j].op) else {
                        break;
                    };
                    if let Some(hit) = resolve_stub(tgt) {
                        if hit.1.contains("GetProcAddress") {
                            for k in j + 1..(j + 8).min(ins.len()) {
                                if ins[k].mn != "str" {
                                    continue;
                                }
                                let Some((r1, rb, off, _)) =
                                    match_reg_bracket(&ins[k].op)
                                else {
                                    continue;
                                };
                                if r1 != "r0"
                                    || !(rb.starts_with('r')
                                        || matches!(rb.as_str(), "sb" | "sl" | "fp"))
                                {
                                    continue;
                                }
                                let mut base: Option<i64> = None;
                                let lo = idx.saturating_sub(400);
                                let mut b = idx;
                                while b > lo + 1 {
                                    b -= 1;
                                    if ins[b].mn == "ldr"
                                        && ins[b]
                                            .op
                                            .starts_with(&format!("{rb}, [pc"))
                                    {
                                        base = litval(m, &ins[b]);
                                        break;
                                    }
                                    if ins[b].mn == "push"
                                        && ins[b].op.contains("lr")
                                    {
                                        break;
                                    }
                                }
                                if let Some(base) = base.filter(|v| *v != 0) {
                                    slots.push((base, off));
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
        if !slots.is_empty() {
            out.push(GpaCaller {
                caller: m.name.to_lowercase(),
                m,
                ins,
                slots,
            });
        }
    }
    out
}

struct GpaCall {
    caller: String,
    addr: String,
    dead: Vec<String>,
    stack: Vec<i64>,
}

impl GpaCall {
    fn to_json(&self) -> Json {
        obj(vec![
            ("caller", Json::str(&self.caller)),
            ("addr", Json::str(&self.addr)),
            ("dead", jarr_str(&self.dead)),
            ("stack", jarr_i64(&self.stack)),
        ])
    }
    fn obs(&self) -> i64 {
        let top = self
            .dead
            .iter()
            .filter_map(|r| r.strip_prefix('r'))
            .filter_map(|d| d.parse::<i64>().ok())
            .max();
        top.map(|t| t + 1).unwrap_or(0) + self.stack.len() as i64
    }
}

fn gpa_slot_calls(
    inputs: &FwInputs,
    dll_name: &str,
    export_name: &str,
) -> Vec<GpaCall> {
    let mut out = Vec::new();
    for c in gpa_callers(inputs, dll_name, export_name) {
        let byslot: HashSet<(i64, i64)> = c.slots.iter().copied().collect();
        let ins = &c.ins;
        for idx in 0..ins.len() {
            if ins[idx].mn != "ldr" {
                continue;
            }
            let Some((rt, rb, off, _)) = match_reg_bracket(&ins[idx].op)
            else {
                continue;
            };
            if !(rt.starts_with('r') || rt == "ip" || rt == "lr")
                || !(rb.starts_with('r') || matches!(rb.as_str(), "sb" | "sl" | "fp"))
            {
                continue;
            }
            let mut base: Option<i64> = None;
            let lo = idx.saturating_sub(80);
            let mut b = idx;
            while b > lo + 1 {
                b -= 1;
                if ins[b].mn == "ldr"
                    && ins[b].op.starts_with(&format!("{rb}, [pc"))
                {
                    base = litval(c.m, &ins[b]);
                    break;
                }
                if matches!(rb.as_str(), "r0" | "r1" | "r2" | "r3" | "ip")
                    && (ins[b].mn.starts_with("bl") || ins[b].mn == "bx")
                {
                    break;
                }
            }
            let Some(base) = base.filter(|v| *v != 0) else {
                continue;
            };
            if !byslot.contains(&(base, off)) {
                continue;
            }
            for j in idx + 1..(idx + 31).min(ins.len()) {
                if (ins[j].mn == "bx" || ins[j].mn == "blx")
                    && ins[j].op.trim() == rt
                {
                    let mut cj = j;
                    if j > 0
                        && ins[j - 1].mn == "mov"
                        && ins[j - 1].op == "lr, pc"
                    {
                        cj = j - 1;
                    }
                    let win = build_window(ins, cj, 18);
                    let (dead, stack) = classify_window(&win);
                    out.push(GpaCall {
                        caller: c.caller.clone(),
                        addr: format!("{:#x}", ins[j].addr),
                        dead: dead.into_iter().filter(|r| r != &rt).collect(),
                        stack,
                    });
                    break;
                }
                if ins[j].mn.starts_with("bl") && ins[j].op.trim() != rt {
                    if matches!(rt.as_str(), "r0" | "r1" | "r2" | "r3" | "ip" | "lr")
                    {
                        break;
                    }
                }
            }
        }
    }
    out
}

pub fn apply_gpa_slot_callsite(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:gpa-slot-callsite";
    const MECH: &str = "gpa-slot-callsite";
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if s.confidence.as_deref() != Some("low")
                || s.export_kind.as_deref() == Some("data")
            {
                continue;
            }
            let Some(filed) = s.filed.filter(|f| (1..=4).contains(f)) else {
                continue;
            };
            if !s
                .evidence
                .iter()
                .any(|t| t == &format!("owncode:prologue-{filed}args"))
            {
                continue;
            }
            if noargc_n(&s.evidence) != 0
                || s.evidence.iter().any(|t| t.contains("split"))
                || blocked_excl(&s.evidence, &[])
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let mut donor_argcs: BTreeSet<i64> = BTreeSet::new();
            for (m2, entries) in &results.modules {
                if m2 == &module {
                    continue;
                }
                if let Some((_, e2)) = entries.iter().find(|(k, _)| k == &key) {
                    if e2.usable()
                        && !e2.prototype().unwrap_or("").contains("...")
                    {
                        if let Some(a2) = filed_argc_of(e2) {
                            donor_argcs.insert(a2);
                        }
                    }
                }
            }
            if !donor_argcs.is_empty()
                && donor_argcs != BTreeSet::from([filed])
            {
                continue;
            }
            let calls = gpa_slot_calls(inputs, &module, &key);
            if calls.is_empty() {
                continue;
            }
            let mut exact = 0;
            let mut contradict = 0;
            for c in &calls {
                let top = c
                    .dead
                    .iter()
                    .filter_map(|r| r.strip_prefix('r'))
                    .filter_map(|d| d.parse::<i64>().ok())
                    .max()
                    .unwrap_or(-1);
                if !c.stack.is_empty() || top > filed - 1 {
                    contradict += 1;
                } else if top == filed - 1 {
                    exact += 1;
                }
            }
            let calls_json =
                Json::Arr(calls.iter().map(|c| c.to_json()).collect());
            if contradict != 0 || exact == 0 {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    (
                        "reason",
                        Json::str(if contradict != 0 {
                            "slot-call-contradicts"
                        } else {
                            "no-exact-slot-call"
                        }),
                    ),
                    ("filed_argc", Json::int(filed)),
                    ("slot_calls", calls_json),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", jopt_str(&s.proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("filed_argc", Json::int(filed)),
                ("slot_calls", calls_json),
            ]));
            promote_medium(results, &module, &key, s.evidence, TAG, None);
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

struct GpaWrapper {
    json: Json,
    exact_prefix: Vec<i64>,
    callers: Vec<GpaCall>,
}

fn gpa_slot_wrappers(
    inputs: &FwInputs,
    dll_name: &str,
    export_name: &str,
) -> Vec<GpaWrapper> {
    let mut out = Vec::new();
    for c in gpa_callers(inputs, dll_name, export_name) {
        let slot_addrs: HashSet<i64> =
            c.slots.iter().map(|(base, off)| base + off).collect();
        let ins = &c.ins;
        let mut bls: HashMap<i64, Vec<usize>> = HashMap::new();
        for (idx, i) in ins.iter().enumerate() {
            if i.mn == "bl" {
                if let Some(tgt) = parse_int_token(&i.op) {
                    bls.entry(tgt).or_default().push(idx);
                }
            }
        }
        for idx in 0..ins.len() {
            if ins[idx].mn != "ldr" {
                continue;
            }
            let Some((rb, n)) = reg_token(&ins[idx].op) else {
                continue;
            };
            if !ins[idx].op[n..].starts_with(", [pc") {
                continue;
            }
            match litval(c.m, &ins[idx]) {
                Some(v) if slot_addrs.contains(&v) => {}
                _ => continue,
            }
            let mut callj: Option<usize> = None;
            let mut rt: Option<String> = None;
            for j in idx + 1..(idx + 41).min(ins.len()) {
                if ins[j].mn == "ldr" {
                    if let Some((r1, n1)) = reg_token(&ins[j].op) {
                        if ins[j].op[n1..] == format!(", [{rb}]")
                            && (r1.starts_with('r') || r1 == "ip" || r1 == "lr")
                        {
                            rt = Some(r1);
                        }
                    }
                }
                if let Some(rt) = &rt {
                    let mn = ins[j].mn.as_str();
                    let bx_cond = mn == "bx"
                        || (mn.len() == 4
                            && mn.starts_with("bx")
                            && matches!(
                                &mn[2..],
                                "eq" | "ne" | "gt" | "lt" | "ge" | "le" | "hi"
                                    | "ls" | "cs" | "cc" | "mi" | "pl"
                            ));
                    if bx_cond && ins[j].op.trim() == rt {
                        callj = Some(j);
                        break;
                    }
                }
            }
            let Some(callj) = callj else { continue };
            let mut start = idx;
            let lo = idx.saturating_sub(120);
            let mut b = idx;
            while b > lo + 1 {
                b -= 1;
                let bi = &ins[b];
                if (bi.mn == "bx" && bi.op.trim() == "lr")
                    || (bi.mn.starts_with("pop") && bi.op.contains("pc"))
                    || (bi.mn.starts_with("ldm") && bi.op.contains("pc"))
                {
                    start = b + 1;
                    break;
                }
            }
            let mut sidx = start;
            for b in start..(idx).min(start + 8) {
                if matches!(ins[b].mn.as_str(), "push" | "str" | "mov" | "sub") {
                    sidx = b;
                    break;
                }
            }
            let mut saves: BTreeMap<i64, String> = BTreeMap::new();
            let mut restores: BTreeMap<i64, String> = BTreeMap::new();
            for w in &ins[sidx..=callj] {
                if w.mn != "mov" {
                    continue;
                }
                let parts: Vec<&str> = w.op.split(", ").collect();
                if parts.len() != 2 {
                    continue;
                }
                let (dst, src) = (parts[0], parts[1]);
                let is_arg = matches!(src, "r0" | "r1" | "r2" | "r3");
                let dst_ok = (dst.starts_with('r')
                    && dst[1..].chars().all(|c| c.is_ascii_digit()))
                    || matches!(dst, "sb" | "sl" | "fp");
                if is_arg
                    && dst_ok
                    && !matches!(dst, "r0" | "r1" | "r2" | "r3")
                {
                    saves.insert(src[1..].parse().unwrap(), dst.to_string());
                }
                let src_ok = (src.starts_with('r')
                    && src[1..].chars().all(|c| c.is_ascii_digit()))
                    || matches!(src, "sb" | "sl" | "fp");
                if matches!(dst, "r0" | "r1" | "r2" | "r3") && src_ok {
                    restores.insert(dst[1..].parse().unwrap(), src.to_string());
                }
            }
            let exact: Vec<i64> = saves
                .iter()
                .filter(|(k, v)| restores.get(k) == Some(v))
                .map(|(k, _)| *k)
                .collect();
            let waddr = ins[sidx].addr;
            let mut callers = Vec::new();
            if let Some(idxs) = bls.get(&waddr) {
                for &cidx in idxs {
                    let win = build_window(ins, cidx, 18);
                    let (dead, stack) = classify_window(&win);
                    callers.push(GpaCall {
                        caller: c.caller.clone(),
                        addr: format!("{:#x}", ins[cidx].addr),
                        dead,
                        stack,
                    });
                }
            }
            let json = obj(vec![
                ("caller", Json::str(&c.caller)),
                ("wrapper", Json::str(&format!("{waddr:#x}"))),
                ("bx", Json::str(&format!("{:#x}", ins[callj].addr))),
                ("exact_prefix", jarr_i64(&exact)),
                (
                    "callers",
                    Json::Arr(
                        callers
                            .iter()
                            .map(|cc| {
                                obj(vec![
                                    ("addr", Json::str(&cc.addr)),
                                    ("dead", jarr_str(&cc.dead)),
                                    ("stack", jarr_i64(&cc.stack)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            out.push(GpaWrapper {
                json,
                exact_prefix: exact,
                callers,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Ensemble witness + stub variadic
// ---------------------------------------------------------------------------

struct CalleeCtx<'a> {
    inputs: &'a FwInputs<'a>,
    /// Ordered (module_lower, va) -> key, dict insertion order.
    export_by_va: Vec<((String, i64), String)>,
    export_map: HashMap<(String, i64), String>,
    ordname: HashMap<(String, i64), String>,
    iat_maps: HashMap<String, IatMap>,
    insn_cache: std::cell::RefCell<HashMap<String, Vec<TextInsn>>>,
}

impl<'a> CalleeCtx<'a> {
    fn new(inputs: &'a FwInputs<'a>) -> Self {
        let mut export_by_va: Vec<((String, i64), String)> = Vec::new();
        let mut export_map: HashMap<(String, i64), String> = HashMap::new();
        let mut ordname = HashMap::new();
        let mut iat_maps = HashMap::new();
        for m in dedup_mods_sorted(inputs) {
            let mlow = m.name.to_lowercase();
            iat_maps.insert(mlow.clone(), import_iat_map(m));
            for e in &m.pe.exports {
                if let Some(name) = &e.name {
                    ordname.insert((mlow.clone(), e.ordinal as i64), name.clone());
                }
                if e.forwarder.is_none() {
                    let va = (m.pe.image_base as i64 + ((e.rva & !1) as i64))
                        & 0xFFFF_FFFF;
                    let k = (mlow.clone(), va);
                    let v = export_key_of(e);
                    match export_by_va.iter_mut().find(|(kk, _)| kk == &k) {
                        Some((_, vv)) => *vv = v.clone(),
                        None => export_by_va.push((k.clone(), v.clone())),
                    }
                    export_map.insert(k, v);
                }
            }
        }
        CalleeCtx {
            inputs,
            export_by_va,
            export_map,
            ordname,
            iat_maps,
            insn_cache: std::cell::RefCell::new(HashMap::new()),
        }
    }

    fn resolve_callee(&self, module: &str, tgt: i64) -> Option<(String, String)> {
        let mlow = module.to_lowercase();
        let m = mod_for_lower(self.inputs, &mlow)?;
        let iat = self.iat_maps.get(&mlow)?;
        let (cmod, mut ckey) =
            resolve_iat_thunk_target(m, tgt - m.pe.image_base as i64, iat)?;
        if let Some(rest) = ckey.strip_prefix("Ordinal_") {
            if let Ok(ord) = rest.parse::<i64>() {
                if let Some(name) =
                    self.ordname.get(&(cmod.to_lowercase(), ord))
                {
                    ckey = name.clone();
                }
            }
        }
        Some((cmod, ckey))
    }

    fn callee_entry<'r>(
        &self,
        results: &'r Results,
        hit: &(String, String),
    ) -> Option<&'r crate::model::Entry> {
        for (m2, entries) in &results.modules {
            if m2.to_lowercase() == hit.0.to_lowercase() {
                return entries
                    .iter()
                    .find(|(k, _)| k == &hit.1)
                    .map(|(_, e)| e);
            }
        }
        None
    }

    fn callee_argc(
        &self,
        results: &Results,
        module: &str,
        tgt: Option<i64>,
    ) -> Option<i64> {
        let tgt = tgt?;
        let mlow = module.to_lowercase();
        let hit = match self.export_map.get(&(mlow.clone(), tgt & !1)) {
            Some(key) if !key.is_empty() => (mlow, key.clone()),
            _ => self.resolve_callee(module, tgt)?,
        };
        let entry = self.callee_entry(results, &hit)?;
        if !entry.usable() || entry.prototype().unwrap_or("").contains("...") {
            return None;
        }
        filed_argc_of(entry)
    }

    fn unread_proof(
        &self,
        results: &Results,
        module: &str,
        own: &OwnCode,
        min_incoming: i64,
    ) -> bool {
        if own.call_arg_origin.is_empty() || own.unresolved_calls != 0 {
            return false;
        }
        if own.call_stack_stores.iter().any(|(_, s)| !s.is_empty()) {
            return false;
        }
        for (tgt, origin) in &own.call_arg_origin {
            let Some(c) = self.callee_argc(results, module, *tgt) else {
                return false;
            };
            if c > 4 {
                return false;
            }
            if origin.iter().enumerate().any(|(j, v)| {
                v.map(|v| v as i64 >= min_incoming && (j as i64) < c)
                    .unwrap_or(false)
            }) {
                return false;
            }
        }
        true
    }

    fn insns_for(&self, module: &str) -> Vec<TextInsn> {
        let mlow = module.to_lowercase();
        if let Some(v) = self.insn_cache.borrow().get(&mlow) {
            return v.clone();
        }
        let ins = mod_for_lower(self.inputs, &mlow)
            .map(|m| (*exec_insns_cached(m)).clone())
            .unwrap_or_default();
        self.insn_cache
            .borrow_mut()
            .insert(mlow, ins.clone());
        ins
    }

    fn target_va_for(&self, module: &str, key: &str) -> Option<i64> {
        let mlow = module.to_lowercase();
        self.export_by_va
            .iter()
            .find(|((m2, _), k2)| m2 == &mlow && k2 == key)
            .map(|((_, va), _)| *va)
    }

    fn stack_store_top(&self, module: &str, key: &str, k: i64) -> i64 {
        if k <= 4 {
            return 0;
        }
        let Some(target) = self.target_va_for(module, key) else {
            return 0;
        };
        if mod_for_lower(self.inputs, &module.to_lowercase()).is_none() {
            return 0;
        }
        let ins = self.insns_for(module);
        let want: Vec<i64> = (0..k - 4).map(|t| 4 * t).collect();
        let mut found = 0;
        for i in 0..ins.len() {
            if !ins[i].mn.starts_with("bl") {
                continue;
            }
            if parse_int_token(ins[i].op.trim()) != Some(target) {
                continue;
            }
            let mut stores = Vec::new();
            let mut j = i as i64 - 1;
            while j >= 0 && (i as i64 - j) <= 12 {
                let y = &ins[j as usize];
                match (y.mn == "str").then(|| match_store_sp(&y.op)).flatten() {
                    Some((_, off)) => {
                        stores.push(off);
                        j -= 1;
                    }
                    None => break,
                }
            }
            stores.sort();
            if stores == want {
                found += 1;
            }
        }
        found
    }

    fn stack_top_synthesis(&self, module: &str, key: &str, k: i64) -> i64 {
        if k <= 4 {
            return 0;
        }
        let Some(target) = self.target_va_for(module, key) else {
            return 0;
        };
        if mod_for_lower(self.inputs, &module.to_lowercase()).is_none() {
            return 0;
        }
        let ins = self.insns_for(module);
        const SRC_FIRST: [&str; 11] = [
            "str", "strb", "strh", "cmp", "cmn", "tst", "teq", "push", "stm",
            "stmdb", "stmia",
        ];
        let top_off = 4 * (k - 5);
        let mut found = 0;
        for i in 0..ins.len() {
            if !ins[i].mn.starts_with("bl") {
                continue;
            }
            if parse_int_token(ins[i].op.trim()) != Some(target) {
                continue;
            }
            let mut window: Vec<&TextInsn> = Vec::new();
            let mut j = i as i64 - 1;
            while j >= 0 && j > i as i64 - 11 {
                let y = &ins[j as usize];
                if y.mn.starts_with("bl")
                    || (y.mn == "bx" && y.op.trim() == "lr")
                {
                    break;
                }
                window.push(y);
                j -= 1;
            }
            window.reverse();
            let mut stores: Vec<(i64, String, bool)> = Vec::new();
            let mut const_regs: HashSet<String> = HashSet::new();
            for y in &window {
                if y.mn == "mov" || y.mn == "mvn" {
                    if let Some((dst, src)) = y.op.trim().split_once(", #") {
                        if parse_imm_lower(src).is_some() {
                            if let Some((reg, n)) = reg_token(dst) {
                                if n == dst.len() {
                                    const_regs.insert(reg);
                                }
                            }
                        }
                    }
                }
                if y.mn == "str" {
                    if let Some((reg, off)) = match_store_sp(&y.op) {
                        let is_const = const_regs.contains(&reg);
                        stores.push((off, reg, is_const));
                    }
                }
            }
            let top: Vec<&(i64, String, bool)> =
                stores.iter().filter(|s| s.0 == top_off).collect();
            if top.len() != 1
                || !top[0].2
                || stores.iter().any(|s| s.0 > top_off)
            {
                continue;
            }
            let contains_word = |text: &str, reg: &str| -> bool {
                let bytes = text.as_bytes();
                let mut pos = 0;
                while let Some(found) = text[pos..].find(reg) {
                    let start = pos + found;
                    let end = start + reg.len();
                    let before_ok = start == 0
                        || !(bytes[start - 1].is_ascii_alphanumeric()
                            || bytes[start - 1] == b'_');
                    let after_ok = end >= bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_');
                    if before_ok && after_ok {
                        return true;
                    }
                    pos = start + 1;
                }
                false
            };
            let mut dead_setup = false;
            for (idx, y) in window.iter().enumerate() {
                let op = y.op.trim();
                let reg = ["r0", "r1", "r2", "r3"].iter().find(|r| {
                    op == **r || op.starts_with(&format!("{r},"))
                });
                let Some(reg) = reg else { continue };
                if SRC_FIRST.contains(&y.mn.as_str()) {
                    continue;
                }
                let mut used = false;
                for z in &window[idx + 1..] {
                    let ops = z.op.trim();
                    if SRC_FIRST.contains(&z.mn.as_str()) {
                        if contains_word(ops, reg) {
                            used = true;
                            break;
                        }
                    } else if let Some((_, rest)) = ops.split_once(',') {
                        if contains_word(rest, reg) {
                            used = true;
                            break;
                        }
                    }
                }
                if !used {
                    dead_setup = true;
                    break;
                }
            }
            if !dead_setup {
                found += 1;
            }
        }
        found
    }

    fn internal_forward(
        &self,
        module: &str,
        own: &OwnCode,
    ) -> Option<(i64, Json)> {
        // Re-scans the callee body from module bytes: owncode
        // evidence, removed when masked (crate::loso).
        if crate::loso::masked(self.inputs.loso_mask, "owncode") {
            return None;
        }
        if own.call_arg_origin.len() != 1 || own.unresolved_calls != 0 {
            return None;
        }
        if own.call_stack_stores.iter().any(|(_, s)| !s.is_empty()) {
            return None;
        }
        let (tgt, origin) = &own.call_arg_origin[0];
        let tgt = (*tgt)?;
        if self
            .export_map
            .contains_key(&(module.to_lowercase(), tgt & !1))
        {
            return None;
        }
        let mut k = 0i64;
        while (k as usize) < origin.len()
            && origin[k as usize] == Some(k as u8)
        {
            k += 1;
        }
        if !(1..4).contains(&k) {
            return None;
        }
        if own.rbw_regs.iter().any(|r| (*r as i64) >= k) {
            return None;
        }
        let mut synth: BTreeSet<i64> = BTreeSet::new();
        for rows in [&own.call_const_regs, &own.call_synth_addr_regs] {
            for (t, cs) in rows {
                if *t == Some(tgt) {
                    synth.extend(cs.iter().map(|x| *x as i64));
                }
            }
        }
        if !synth.contains(&k) {
            return None;
        }
        let m = mod_for_lower(self.inputs, &module.to_lowercase())?;
        let trva = (tgt - m.pe.image_base as i64) & !1;
        if trva < 0 || trva > u32::MAX as i64 {
            return None;
        }
        let pd = parse_pdata(&m.pe, &m.data);
        let (end, thumb) = match pd.by_start.get(&(trva as u32)) {
            Some(ent) if ent.has_exact_end() => (ent.end_rva, ent.is_thumb()),
            _ => {
                let next = pd
                    .by_start
                    .keys()
                    .find(|s| **s > trva as u32)
                    .copied()
                    .unwrap_or(trva as u32 + 0x400);
                (next, false)
            }
        };
        let oc = scan_function_owncode(&m.pe, &m.data, trva as u32, end, thumb);
        let consume: BTreeSet<i64> =
            oc.rbw_regs.iter().map(|x| *x as i64).collect();
        if !oc.saw_return
            || oc.is_thunk
            || !(oc.wrapper_shape == "none" || oc.wrapper_shape.is_empty())
            || oc.argc_stack != 0
            || consume.is_empty()
            || !consume
                .iter()
                .all(|v| *v < k || synth.contains(v))
            || consume.iter().max() != Some(&k)
        {
            return None;
        }
        if let Some(argc_reg) = oc.argc_reg {
            if origin.iter().enumerate().any(|(j, v)| {
                v.map(|v| v as i64 >= k && (j as i64) < argc_reg)
                    .unwrap_or(false)
            }) {
                return None;
            }
        }
        Some((
            k,
            obj(vec![
                (
                    "callee_consume",
                    jarr_i64(&consume.iter().copied().collect::<Vec<_>>()),
                ),
                (
                    "synth",
                    jarr_i64(&synth.iter().copied().collect::<Vec<_>>()),
                ),
            ]),
        ))
    }

    fn forward_witness(
        &self,
        results: &Results,
        module: &str,
        own: &OwnCode,
        detail_row: Option<&Json>,
    ) -> Option<(i64, Json)> {
        if own.is_stub
            || !(own.wrapper_shape == "none" || own.wrapper_shape.is_empty())
            || !own.rbw_regs.is_empty()
        {
            return None;
        }
        let mut fwd: Vec<(Option<i64>, i64)> = Vec::new();
        for (tgt, org) in &own.call_arg_origin {
            let mut k = 0i64;
            while (k as usize) < org.len()
                && org[k as usize] == Some(k as u8)
            {
                k += 1;
            }
            if k >= 1 && org[k as usize..].iter().all(|v| v.is_none()) {
                fwd.push((*tgt, k));
            } else if org.iter().any(|v| v.is_some()) {
                return None;
            }
        }
        if fwd.len() != 1 {
            return None;
        }
        let (tgt, k) = fwd[0];
        if k >= 4 {
            return None;
        }
        let mut live: Vec<i64> =
            own.live_at_call.iter().map(|x| *x as i64).collect();
        live.sort();
        if live != (0..k).collect::<Vec<_>>() {
            return None;
        }
        if !pseudo_empty_return(detail_row) {
            return None;
        }
        let (cmod, ckey) = self.resolve_callee(module, tgt?)?;
        let centry = self.callee_entry(results, &(cmod.clone(), ckey.clone()))?;
        if !centry.usable() {
            return None;
        }
        let cargc = filed_argc_of(centry)?;
        if cargc <= k {
            return None;
        }
        let idx = own
            .call_arg_origin
            .iter()
            .position(|(t, _)| *t == tgt)?;
        let consts: HashSet<i64> = own
            .call_const_regs
            .get(idx)
            .map(|(_, v)| v.iter().map(|x| *x as i64).collect())
            .unwrap_or_default();
        let synth: HashSet<i64> = own
            .call_synth_addr_regs
            .get(idx)
            .map(|(_, v)| v.iter().map(|x| *x as i64).collect())
            .unwrap_or_default();
        if !(k..cargc.min(4)).all(|v| consts.contains(&v) || synth.contains(&v))
        {
            return None;
        }
        if cargc > 4 {
            let slots: HashSet<i64> = own
                .call_stack_stores
                .get(idx)
                .map(|(_, stores)| {
                    stores
                        .iter()
                        .filter(|(_, kind, _)| {
                            matches!(kind.as_str(), "const" | "synth" | "addr")
                        })
                        .map(|(slot, _, _)| *slot)
                        .collect()
                })
                .unwrap_or_default();
            if !(0..cargc - 4).all(|v| slots.contains(&v)) {
                return None;
            }
        }
        Some((
            k,
            obj(vec![
                ("callee_module", Json::str(&cmod)),
                ("callee_export", Json::str(&ckey)),
                ("callee_argc", Json::int(cargc)),
            ]),
        ))
    }
}

pub fn apply_ensemble_witness(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:ensemble-witness";
    const MECH: &str = "ensemble-witness";
    let detail = pseudo_map(inputs.pseudo_detail);
    let sites_map = sites_by_target(inputs);
    let ctx = CalleeCtx::new(inputs);
    let empty_own = OwnCode {
        wrapper_shape: "none".to_string(),
        ..Default::default()
    };
    let mut changes = Vec::new();
    let mut held = Vec::new();
    'entries: for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s) {
                continue;
            }
            let placeholder = is_placeholder_proto(s.proto.as_deref(), &key);
            let own = own_of(inputs, &module, &key).unwrap_or(&empty_own);
            let detail_row = detail.get(&(module.clone(), key.clone())).copied();
            let fwd = ctx.forward_witness(results, &module, own, detail_row);
            let int_fwd = if fwd.is_none() {
                ctx.internal_forward(&module, own)
            } else {
                None
            };
            let (fwd_k, fwd_info) = match &fwd {
                Some((k, info)) => (Some(*k), Some(info.clone())),
                None => (None, None),
            };
            let (int_k, int_info) = match &int_fwd {
                Some((k, info)) => (Some(*k), Some(info.clone())),
                None => (None, None),
            };
            let k = if placeholder {
                fwd_k.or(int_k)
            } else {
                s.filed
            };
            if placeholder && fwd_k.is_none() && int_k.is_none() {
                let n_noargc = noargc_n(&s.evidence) + nand_noargc_n(&s.evidence);
                let detail_empty = !detail_row
                    .map(|o| {
                        !obs_ints(o, "rbw_a").is_empty()
                            || !obs_ints(o, "stack_a").is_empty()
                    })
                    .unwrap_or(false);
                if own.is_stub
                    && (own.sealed_zero
                        || (own.arg_deref.is_empty()
                            && own.arg_deref_transfer.is_empty()
                            && ctx.unread_proof(results, &module, own, 0)))
                    && own.rbw_regs.is_empty()
                    && own.indirect_call_live.is_empty()
                    && n_noargc >= 1
                    && agree_n(&s.evidence) == 0
                    && nand_agree_n(&s.evidence) == 0
                    && !s.evidence.iter().any(|t| t.contains("split"))
                    && !blocked_excl(&s.evidence, &["conflict"])
                    && stream_entry_verb(&key).is_none()
                    && detail_empty
                {
                    let mut donor0: BTreeSet<i64> = BTreeSet::new();
                    for (m2, entries) in &results.modules {
                        if m2 == &module {
                            continue;
                        }
                        if let Some((_, e2)) =
                            entries.iter().find(|(kk, _)| kk == &key)
                        {
                            if e2.usable()
                                && !e2.prototype().unwrap_or("").contains("...")
                            {
                                if let Some(a2) = filed_argc_of(e2) {
                                    donor0.insert(a2);
                                }
                            }
                        }
                    }
                    if donor0.iter().all(|a| *a == 0) {
                        let ret = if s
                            .evidence
                            .iter()
                            .any(|t| t == "owncode:no-retval")
                            && !own.returns_value
                        {
                            "void"
                        } else {
                            "DWORD"
                        };
                        let new_proto = format!("{ret} {key}(void);");
                        let mut weak0 = vec!["noargc-sites".to_string()];
                        if s.evidence.iter().any(|t| t.starts_with("retval:")) {
                            weak0.push("retval".to_string());
                        }
                        changes.push(obj(vec![
                            ("module", Json::str(&module)),
                            ("export", Json::str(&key)),
                            ("mechanism", Json::str(MECH)),
                            ("old_prototype", jopt_str(&s.proto)),
                            ("new_prototype", Json::str(&new_proto)),
                            ("old_tier", jopt_str(&s.confidence)),
                            ("new_tier", Json::str("medium")),
                            ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                            ("filed_argc", Json::int(0)),
                            (
                                "strong",
                                Json::Arr(vec![Json::str("sealed-body")]),
                            ),
                            ("weak", jarr_str(&weak0)),
                            ("noargc_sites", Json::int(n_noargc)),
                        ]));
                        promote_medium(
                            results,
                            &module,
                            &key,
                            s.evidence.clone(),
                            TAG,
                            Some(new_proto),
                        );
                        continue;
                    }
                }
            }
            let Some(k) = k.filter(|k| *k >= 1) else {
                continue;
            };
            if !placeholder && fwd_k.is_some() && fwd_k != Some(k) {
                continue;
            }
            let rbw = &own.rbw_regs;
            let live: HashSet<i64> = own
                .live_at_call
                .iter()
                .chain(own.jumpthrough_call_live.iter())
                .map(|x| *x as i64)
                .collect();
            let indirect: HashSet<i64> = own
                .indirect_call_live
                .iter()
                .map(|x| *x as i64)
                .collect();
            let empty_sites: Vec<(String, &CallSite)> = Vec::new();
            let sites_all = sites_map
                .get(&(mlow.clone(), key.clone()))
                .unwrap_or(&empty_sites);
            let exact_static = !placeholder
                && (1..=4).contains(&k)
                && !rbw.is_empty()
                && rbw.iter().max().map(|v| *v as i64) == Some(k - 1)
                && indirect.iter().all(|v| *v < k)
                && (live.iter().all(|v| *v < k)
                    || ctx.unread_proof(results, &module, own, k))
                && own.argc_stack == 0
                && (own.wrapper_shape == "none" || own.wrapper_shape.is_empty())
                && own.saw_return
                && !key.starts_with('?')
                && !sites_all
                    .iter()
                    .any(|(_, site)| site.argc.unwrap_or(0) > k);
            let pseudo_exact = detail_row
                .map(|o| {
                    obs_ints(o, "rbw_a") == (0..k.min(4)).collect::<Vec<_>>()
                        && obs_ints(o, "rbw_b")
                            == (0..k.min(4)).collect::<Vec<_>>()
                        && (k <= 4
                            || obs_ints(o, "stack_a")
                                == (0..k - 4).collect::<Vec<_>>())
                        && obs_str(o, "exit_a").as_deref() == Some("returned")
                        && obs_str(o, "exit_b").as_deref() == Some("returned")
                })
                .unwrap_or(false);
            if (noargc_n(&s.evidence) != 0 && !exact_static && !pseudo_exact)
                || s.evidence.iter().any(|t| t.contains("split"))
                || blocked_excl(&s.evidence, &["conflict"])
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            // Donor votes in results iteration order.
            let mut donor_votes: Vec<(i64, Vec<String>)> = Vec::new();
            for (m2, entries) in &results.modules {
                if m2 == &module {
                    continue;
                }
                if let Some((_, e2)) = entries.iter().find(|(kk, _)| kk == &key)
                {
                    if e2.usable()
                        && !e2.prototype().unwrap_or("").contains("...")
                    {
                        if let Some(a2) = filed_argc_of(e2) {
                            let proto =
                                e2.prototype().unwrap_or("").to_string();
                            match donor_votes.iter_mut().find(|(a, _)| *a == a2)
                            {
                                Some((_, v)) => v.push(proto),
                                None => donor_votes.push((a2, vec![proto])),
                            }
                        }
                    }
                }
            }
            let donor_argcs: BTreeSet<i64> =
                donor_votes.iter().map(|(a, _)| *a).collect();
            if !donor_argcs.is_empty() && donor_argcs != BTreeSet::from([k]) {
                let (maj, protos) = donor_votes
                    .iter()
                    .max_by_key(|(_, v)| v.len())
                    .map(|(a, v)| (*a, v.clone()))
                    .unwrap();
                // Python max() keeps the first maximal item; max_by_key
                // keeps the last, so recompute first-maximal.
                let max_len = donor_votes.iter().map(|(_, v)| v.len()).max().unwrap();
                let (maj, protos) = donor_votes
                    .iter()
                    .find(|(_, v)| v.len() == max_len)
                    .map(|(a, v)| (*a, v.clone()))
                    .unwrap_or((maj, protos));
                let n_maj = protos.len() as i64;
                let n_min: i64 = donor_votes
                    .iter()
                    .filter(|(a, _)| *a != maj)
                    .map(|(_, v)| v.len() as i64)
                    .sum();
                let ic_wrapper = own
                    .internal_callee
                    .as_ref()
                    .and_then(|ic| ic.get("wrapper_argc"))
                    .and_then(|v| v.as_i64());
                let detail_ok = detail_row
                    .map(|o| {
                        obs_ints(o, "rbw_a")
                            == (0..maj.min(4)).collect::<Vec<_>>()
                            && obs_str(o, "exit_a").as_deref()
                                == Some("returned")
                            && obs_str(o, "exit_b").as_deref()
                                == Some("returned")
                    })
                    .unwrap_or(false);
                if n_maj >= 3
                    && n_min * 3 <= n_maj
                    && ic_wrapper == Some(maj)
                    && detail_ok
                {
                    if let Some(proto) = majority_proto(protos) {
                        if let Some(new_proto) =
                            rename_prototype(&proto, &key, &key)
                        {
                            let votes_json = Json::Obj(
                                donor_votes
                                    .iter()
                                    .map(|(a, v)| {
                                        (a.to_string(), Json::int(v.len() as i64))
                                    })
                                    .collect(),
                            );
                            changes.push(obj(vec![
                                ("module", Json::str(&module)),
                                ("export", Json::str(&key)),
                                ("mechanism", Json::str(MECH)),
                                ("old_prototype", jopt_str(&s.proto)),
                                ("new_prototype", Json::str(&new_proto)),
                                ("old_tier", jopt_str(&s.confidence)),
                                ("new_tier", Json::str("medium")),
                                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                                ("filed_argc", Json::int(k)),
                                ("corrected_argc", Json::int(maj)),
                                (
                                    "strong",
                                    Json::Arr(vec![
                                        Json::str("donor-majority"),
                                        Json::str("internal-callee"),
                                        Json::str("pseudo-exact"),
                                    ]),
                                ),
                                ("weak", Json::Arr(vec![])),
                                ("donor_votes", votes_json),
                            ]));
                            promote_medium(
                                results,
                                &module,
                                &key,
                                s.evidence.clone(),
                                TAG,
                                Some(new_proto),
                            );
                            continue;
                        }
                    }
                }
                continue;
            }
            let mut strong: Vec<String> = Vec::new();
            let mut weak: Vec<String> = Vec::new();
            let mut info: Vec<(&str, Json)> = Vec::new();
            if fwd_k == Some(k) {
                strong.push("forward-consumption".to_string());
                info.push(("forward", fwd_info.clone().unwrap()));
            }
            if donor_argcs == BTreeSet::from([k]) {
                strong.push("donor".to_string());
            }
            if exact_static {
                strong.push("exact-static-consumption".to_string());
                let mut sorted_rbw: Vec<i64> =
                    rbw.iter().map(|x| *x as i64).collect();
                sorted_rbw.sort();
                info.push(("exact_static_rbw", jarr_i64(&sorted_rbw)));
            }
            if int_k == Some(k) {
                strong.push("internal-forward-consumption".to_string());
                info.push(("internal_forward", int_info.clone().unwrap()));
                weak.push("synth-top".to_string());
            }
            let n_agree = agree_n(&s.evidence);
            let n_nand = nand_agree_n(&s.evidence);
            if n_agree != 0 {
                weak.push("sites".to_string());
            }
            if n_nand != 0 {
                weak.push("nand-sites".to_string());
            }
            let agreeing: Vec<&(String, &CallSite)> = sites_all
                .iter()
                .filter(|(_, site)| site.argc.is_some())
                .collect();
            let callers: HashSet<&str> =
                agreeing.iter().map(|(c, _)| c.as_str()).collect();
            if !agreeing.is_empty()
                && agreeing.iter().all(|(_, site)| site.argc == Some(k))
            {
                let top = (k - 1).to_string();
                let deliberate = |site: &CallSite| -> bool {
                    arg_map_get(&site.arg_strong, &top)
                        .map(|v| json_truthy(v))
                        .unwrap_or(false)
                        || arg_map_get(&site.arg_consts, &top)
                            .map(|v| json_truthy(v))
                            .unwrap_or(false)
                        || (k <= 4
                            && arg_map_get(&site.arg_types, &top)
                                .map(|v| json_truthy(v))
                                .unwrap_or(false))
                };
                let n_deliberate =
                    agreeing.iter().filter(|(_, site)| deliberate(site)).count();
                if n_deliberate != 0 {
                    weak.push("deliberate-top".to_string());
                    info.push((
                        "deliberate_top_sites",
                        Json::int(n_deliberate as i64),
                    ));
                } else if k > 4 && own.sealed_zero {
                    let n_stack = ctx.stack_store_top(&module, &key, k);
                    if n_stack != 0 {
                        weak.push("deliberate-top".to_string());
                        info.push((
                            "deliberate_top_sites",
                            Json::int(n_stack),
                        ));
                        info.push(("stack_store_top", Json::Bool(true)));
                    }
                }
            }
            if k > 4
                && agreeing.len() == 1
                && agreeing[0].1.argc == Some(k)
                && own.rbw_regs.is_empty()
                && own.arg_deref.is_empty()
                && own.arg_deref_transfer.is_empty()
            {
                let n_synth = ctx.stack_top_synthesis(&module, &key, k);
                if n_synth != 0 {
                    strong.push("stack-top-synthesis".to_string());
                    info.push((
                        "stack_top_synthesis_sites",
                        Json::int(n_synth),
                    ));
                }
            }
            if own.sealed_zero && n_agree != 0 {
                weak.push("sealed-body".to_string());
            }
            if k == 1
                && agreeing.len() >= 3
                && callers.len() >= 2
                && agreeing.iter().all(|(_, site)| site.argc == Some(1))
                && s.evidence
                    .iter()
                    .any(|t| t == "r6:p6:sealed-vs-sites-conflict")
            {
                strong.push("diverse-sites".to_string());
                info.push((
                    "diverse_sites",
                    obj(vec![
                        ("sites", Json::int(agreeing.len() as i64)),
                        ("caller_modules", Json::int(callers.len() as i64)),
                    ]),
                ));
            }
            if !placeholder && n_agree != 0 {
                let wrappers = gpa_slot_wrappers(inputs, &module, &key);
                let good: Vec<&GpaWrapper> = wrappers
                    .iter()
                    .filter(|w| {
                        w.exact_prefix == (0..k).collect::<Vec<_>>()
                            && w.callers.len() >= 2
                            && w.callers.iter().all(|c| c.obs() == k)
                    })
                    .collect();
                let bad = wrappers.iter().any(|w| {
                    !w.exact_prefix.is_empty()
                        && w.exact_prefix != (0..k).collect::<Vec<_>>()
                });
                let bad_callers = wrappers
                    .iter()
                    .flat_map(|w| w.callers.iter())
                    .any(|c| c.obs() > k);
                if !good.is_empty() && !bad && !bad_callers {
                    strong.push("gpa-slot-wrapper".to_string());
                    info.push((
                        "gpa_wrappers",
                        Json::Arr(good.iter().map(|w| w.json.clone()).collect()),
                    ));
                } else if !wrappers.is_empty() && (bad || bad_callers) {
                    continue 'entries;
                }
            }
            if let Some(o) = detail_row {
                let rbw_a = obs_ints(o, "rbw_a");
                let stack_a = obs_ints(o, "stack_a");
                if rbw_a.iter().any(|r| *r >= k.min(4)) {
                    continue;
                }
                if rbw_a == (0..k.min(4)).collect::<Vec<_>>()
                    && (k <= 4 || stack_a == (0..k - 4).collect::<Vec<_>>())
                {
                    strong.push("pseudo-exact".to_string());
                } else if !rbw_a.is_empty()
                    && rbw_a.iter().max() == Some(&(k - 1))
                {
                    weak.push("pseudo-top".to_string());
                } else if placeholder
                    && rbw_a.is_empty()
                    && stack_a.is_empty()
                    && pseudo_empty_return(detail_row)
                {
                    weak.push("pseudo-empty".to_string());
                }
            }
            if s.evidence
                .iter()
                .any(|t| t == &format!("owncode:prologue-{k}args"))
            {
                weak.push("prologue".to_string());
            }
            if let Some(tail_va) = own.tail_b_target_va {
                if (1..=4).contains(&k) {
                    if let Some(c) = ctx.callee_argc(results, &module, Some(tail_va))
                    {
                        let written: HashSet<i64> = own
                            .tail_b_setup_written
                            .iter()
                            .map(|x| *x as i64)
                            .collect();
                        if k < c
                            && c <= 4
                            && (k..c).all(|v| written.contains(&v))
                            && !(0..k).any(|v| written.contains(&v))
                        {
                            weak.push("tail-setup".to_string());
                            info.push(("tail_setup_target_argc", Json::int(c)));
                        }
                    }
                }
            }
            if s.evidence.iter().any(|t| t.starts_with("retval:")) {
                weak.push("retval".to_string());
            }
            if s.evidence.iter().any(|t| t == "owncode:deref-ptr")
                || s.evidence.iter().any(|t| t == "owncode:transfer-deref")
            {
                weak.push("deref".to_string());
            }
            let total = strong.len() + weak.len();
            let promote = (!strong.is_empty() && total >= 2)
                || (weak.len() >= 3
                    && weak.iter().any(|w| w == "sites")
                    && weak
                        .iter()
                        .any(|w| w == "nand-sites" || w == "deliberate-top"));
            if !promote {
                if !strong.is_empty() || weak.len() >= 2 {
                    held.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str(MECH)),
                        ("reason", Json::str("witnesses-below-bar")),
                        ("filed_argc", Json::int(k)),
                        ("strong", jarr_str(&strong)),
                        ("weak", jarr_str(&weak)),
                    ]));
                }
                continue;
            }
            let new_proto = if placeholder {
                let args: Vec<String> =
                    (0..k).map(|i| format!("DWORD a{i}")).collect();
                Some(format!("DWORD {key}({});", args.join(", ")))
            } else {
                s.proto.clone()
            };
            let mut fields: Vec<(&str, Json)> = vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", jopt_str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
                ("filed_argc", Json::int(k)),
                ("strong", jarr_str(&strong)),
                ("weak", jarr_str(&weak)),
            ];
            fields.extend(info);
            changes.push(obj(fields));
            promote_medium(results, &module, &key, s.evidence.clone(), TAG, new_proto);
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

/// A/W pair donor: a placeholder stub whose name ends in `A`
/// while every usable fixed-argc copy of the `W` counterpart
/// (same stem, trailing W) agrees on one argc.  On the fixed
/// population in this image the A-side argc matched the W donor
/// in every measured case, while the reverse direction had
/// exceptions, so only the A side is adopted.  Only the argc is
/// taken from the donor: argument types stay generic DWORD
/// (the string slots differ between the pair) and the return
/// type follows the stub's own evidence, as in stub-variadic.
pub fn apply_aw_pair_donor(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:aw-pair-donor";
    const MECH: &str = "aw-pair-donor";
    let empty_own = OwnCode {
        wrapper_shape: "none".to_string(),
        ..Default::default()
    };
    let mut changes = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            if !key.ends_with('A') || key.len() < 2 || !is_identifier(&key) {
                continue;
            }
            let s = snap(results, &module, &key);
            if !low_none(&s)
                || !is_placeholder_proto(s.proto.as_deref(), &key)
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let own = own_of(inputs, &module, &key).unwrap_or(&empty_own);
            let clean_stub = own.is_stub
                && own.rbw_regs.is_empty()
                && own.arg_deref.is_empty()
                && own.arg_deref_transfer.is_empty()
                && own.stack_ptr.is_empty()
                && own.spill_addrtake_slots.is_empty()
                && own.passthrough_argc.is_none()
                && !own.is_thunk
                && !own.is_tailcall_alias
                && !own.saw_tailcall
                && own.tail_b_target_va.is_none();
            if !clean_stub
                || agree_n(&s.evidence) != 0
                || nand_agree_n(&s.evidence) != 0
                || s.evidence.iter().any(|t| t.contains("split"))
                || blocked_excl(&s.evidence, &["conflict"])
            {
                continue;
            }
            let donor_key = format!("{}W", &key[..key.len() - 1]);
            let mut donor_argcs: BTreeSet<i64> = BTreeSet::new();
            let mut donor_high = false;
            let mut donor_count = 0i64;
            for (_m2, entries) in &results.modules {
                if let Some((_, e2)) = entries.iter().find(|(kk, _)| kk == &donor_key) {
                    if e2.usable()
                        && e2.get_str("export_kind") != Some("data")
                        && !e2.prototype().unwrap_or("").contains("...")
                    {
                        if let Some(a2) = filed_argc_of(e2).filter(|a| *a > 0) {
                            donor_argcs.insert(a2);
                            donor_count += 1;
                            if e2.confidence() == Some("high") {
                                donor_high = true;
                            }
                        }
                    }
                }
            }
            if donor_argcs.is_empty() {
                continue;
            }
            if donor_argcs.len() != 1 || !donor_high {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    (
                        "reason",
                        Json::str(if donor_argcs.len() != 1 {
                            "aw-donor-argc-disagreement"
                        } else {
                            "aw-donor-no-high-confidence-copy"
                        }),
                    ),
                    (
                        "donor_argcs",
                        jarr_i64(&donor_argcs.iter().copied().collect::<Vec<_>>()),
                    ),
                ]));
                continue;
            }
            let argc = *donor_argcs.iter().next().unwrap();
            let ret = if s.evidence.iter().any(|t| t == "owncode:no-retval")
                && !own.returns_value
            {
                "void"
            } else {
                "DWORD"
            };
            let args: Vec<String> =
                (0..argc).map(|i| format!("DWORD a{i}")).collect();
            let new_proto = format!("{ret} {key}({});", args.join(", "));
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("donor_export", Json::str(&donor_key)),
                ("donor_argc", Json::int(argc)),
                ("donor_copies", Json::int(donor_count)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            promote_medium(
                results,
                &module,
                &key,
                s.evidence.clone(),
                TAG,
                Some(new_proto),
            );
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}

pub fn apply_stub_variadic(
    results: &mut Results,
    inputs: &FwInputs,
) -> RuleOut {
    const TAG: &str = "layers:final-witness:stub-variadic";
    const MECH: &str = "stub-variadic";
    let ctx = CalleeCtx::new(inputs);
    let empty_own = OwnCode {
        wrapper_shape: "none".to_string(),
        ..Default::default()
    };
    let mut changes = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let mut forwarder_candidates: Vec<(String, String)> = Vec::new();
    let donor_positive = |results: &Results, module: &str, key: &str| -> BTreeSet<i64> {
        let mut out = BTreeSet::new();
        for (m2, entries) in &results.modules {
            if m2 == module {
                continue;
            }
            if let Some((_, e2)) = entries.iter().find(|(kk, _)| kk == key) {
                if e2.usable() && !e2.prototype().unwrap_or("").contains("...") {
                    if let Some(a2) = filed_argc_of(e2).filter(|a| *a != 0) {
                        out.insert(a2);
                    }
                }
            }
        }
        out
    };
    for module in sorted_modules(results) {
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if s.confidence.as_deref() != Some("none")
                || s.export_kind.as_deref() == Some("data")
                || !is_placeholder_proto(s.proto.as_deref(), &key)
            {
                continue;
            }
            if s.evidence.iter().any(|t| t.starts_with("forwarder:")) {
                forwarder_candidates.push((module.clone(), key.clone()));
            }
            let own = own_of(inputs, &module, &key).unwrap_or(&empty_own);
            if !own.is_stub {
                continue;
            }
            let base = (own.wrapper_shape == "stub"
                || own.wrapper_shape.is_empty())
                && (if own.n_insns == 0 { 99 } else { own.n_insns }) <= 8
                && own.saw_return
                && own.rbw_regs.is_empty()
                && own.indirect_call_live.is_empty()
                && own.arg_deref.is_empty()
                && own.arg_deref_transfer.is_empty()
                && own.stack_ptr.is_empty()
                && own.spill_addrtake_slots.is_empty()
                && !own.is_thunk
                && !own.is_tailcall_alias
                && !own.saw_tailcall
                && own.tail_b_target_va.is_none()
                && own.passthrough_argc.is_none()
                && own
                    .internal_callee
                    .as_ref()
                    .map(|v| !json_truthy(v))
                    .unwrap_or(true)
                && own
                    .setup_tailcall
                    .as_ref()
                    .map(|v| !json_truthy(v))
                    .unwrap_or(true);
            let mut proof: Option<&str> = None;
            if base && own.sealed_zero {
                proof = Some("sealed");
            } else if base
                && !own.call_arg_origin.is_empty()
                && own.unresolved_calls == 0
                && own.call_stack_stores.iter().all(|(_, st)| st.is_empty())
            {
                let ok = own.call_arg_origin.iter().all(|(tgt, origin)| {
                    match ctx.callee_argc(results, &module, *tgt) {
                        Some(c) if c <= 4 => !origin
                            .iter()
                            .enumerate()
                            .any(|(j, v)| v.is_some() && (j as i64) < c),
                        _ => false,
                    }
                });
                if ok {
                    proof = Some("callee-argc");
                }
            }
            let Some(proof) = proof else {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("argument-read-not-disproved")),
                    ("sealed_zero", Json::Bool(own.sealed_zero)),
                    (
                        "rbw_regs",
                        if own_of(inputs, &module, &key).is_some() {
                            jarr_u8(&own.rbw_regs)
                        } else {
                            Json::Null
                        },
                    ),
                    (
                        "live_at_call",
                        if own_of(inputs, &module, &key).is_some() {
                            jarr_u8(&own.live_at_call)
                        } else {
                            Json::Null
                        },
                    ),
                ]));
                continue;
            };
            if !is_identifier(&key)
                || agree_n(&s.evidence) != 0
                || nand_agree_n(&s.evidence) != 0
                || noargc_n(&s.evidence) != 0
                || nand_noargc_n(&s.evidence) != 0
                || s.evidence.iter().any(|t| t.contains("split"))
                || blocked_excl(&s.evidence, &["conflict"])
                || stream_entry_verb(&key).is_some()
            {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("site-or-block-evidence")),
                ]));
                continue;
            }
            let donor_argcs = donor_positive(results, &module, &key);
            if donor_argcs.len() == 1 {
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("reason", Json::str("usable-donor-fixed-contract")),
                    (
                        "donor_argcs",
                        jarr_i64(&donor_argcs.iter().copied().collect::<Vec<_>>()),
                    ),
                ]));
                continue;
            }
            let ret = if s.evidence.iter().any(|t| t == "owncode:no-retval")
                && !own.returns_value
            {
                "void"
            } else {
                "DWORD"
            };
            let new_proto = format!("{ret} {key}(void *, ...);");
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("proof", Json::str(proof)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", Json::str("none")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            promote_medium(
                results,
                &module,
                &key,
                s.evidence.clone(),
                TAG,
                Some(new_proto),
            );
        }
    }
    for (module, key) in forwarder_candidates {
        let s = snap(results, &module, &key);
        if s.confidence.as_deref() != Some("none") {
            continue;
        }
        let mut donor_protos: Vec<String> = Vec::new();
        for (m2, entries) in &results.modules {
            if m2 == &module {
                continue;
            }
            if let Some((_, e2)) = entries.iter().find(|(kk, _)| kk == &key) {
                if e2.usable()
                    && e2.get_str("export_kind") != Some("data")
                {
                    if let Some(p) = e2.prototype() {
                        if !donor_protos.iter().any(|x| x == p) {
                            donor_protos.push(p.to_string());
                        }
                    }
                }
            }
        }
        if donor_protos.len() != 1 {
            continue;
        }
        let new_proto = donor_protos[0].clone();
        changes.push(obj(vec![
            ("module", Json::str(&module)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str(MECH)),
            ("proof", Json::str("forwarder-donor")),
            ("old_prototype", jopt_str(&s.proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", Json::str("none")),
            ("new_tier", Json::str("medium")),
            ("tags_added", Json::Arr(vec![Json::str(TAG)])),
        ]));
        promote_medium(
            results,
            &module,
            &key,
            s.evidence.clone(),
            TAG,
            Some(new_proto),
        );
        held.retain(|h| {
            !(h.get("module").and_then(|v| v.as_str()) == Some(&module)
                && h.get("export").and_then(|v| v.as_str()) == Some(&key))
        });
    }
    for module in sorted_modules(results) {
        let mlow = module.to_lowercase();
        let twin_mod = match mlow.strip_prefix("k.") {
            Some(rest) => rest.to_string(),
            None => format!("k.{mlow}"),
        };
        for key in sorted_keys(results, &module) {
            let s = snap(results, &module, &key);
            if !low_none(&s)
                || !is_identifier(&key)
                || stream_entry_verb(&key).is_some()
            {
                continue;
            }
            let own = own_of(inputs, &module, &key).unwrap_or(&empty_own);
            let clean = own.rbw_regs.is_empty()
                && own.arg_deref.is_empty()
                && own.arg_deref_transfer.is_empty()
                && own.stack_ptr.is_empty()
                && own.spill_addrtake_slots.is_empty()
                && own.passthrough_argc.is_none()
                && own
                    .internal_callee
                    .as_ref()
                    .map(|v| !json_truthy(v))
                    .unwrap_or(true)
                && own
                    .setup_tailcall
                    .as_ref()
                    .map(|v| !json_truthy(v))
                    .unwrap_or(true);
            let mut proof: Option<&str> = None;
            let mut new_proto: Option<String> = None;
            let twin_entry = results
                .modules
                .iter()
                .find(|(m2, _)| m2.to_lowercase() == twin_mod)
                .and_then(|(_, entries)| {
                    entries.iter().find(|(kk, _)| kk == &key).map(|(_, e)| e)
                });
            if let Some(te) = twin_entry {
                if te.usable()
                    && te.prototype().unwrap_or("").contains("...")
                {
                    proof = Some("twin-variadic-donor");
                    new_proto = te.prototype().map(|p| p.to_string());
                }
            }
            let live = &own.indirect_call_live;
            if proof.is_none()
                && clean
                && ((!live.is_empty()
                    && live.iter().enumerate().all(|(i, v)| *v as usize == i)
                    && own.unresolved_calls != 0
                    && own
                        .call_stack_stores
                        .iter()
                        .all(|(_, st)| st.is_empty()))
                    || own.thunk_kind == "kernel")
            {
                proof = Some("forwarding");
                new_proto = Some(format!("DWORD {key}(void *, ...);"));
            }
            if proof.is_none()
                && clean
                && own.indirect_call_live.is_empty()
                && matches!(
                    own.wrapper_shape.as_str(),
                    "none" | "stub" | ""
                )
                && own.saw_return
            {
                let unread = !own.call_arg_origin.is_empty()
                    && own.unresolved_calls == 0
                    && own
                        .call_stack_stores
                        .iter()
                        .all(|(_, st)| st.is_empty())
                    && own.call_arg_origin.iter().all(|(tgt, origin)| {
                        match ctx.callee_argc(results, &module, *tgt) {
                            Some(c) if c <= 4 => !origin
                                .iter()
                                .enumerate()
                                .any(|(j, v)| v.is_some() && (j as i64) < c),
                            _ => false,
                        }
                    });
                if own.sealed_zero || unread {
                    proof = Some("arg-independent");
                    let ret = if s
                        .evidence
                        .iter()
                        .any(|t| t == "owncode:no-retval")
                        && !own.returns_value
                    {
                        "void"
                    } else {
                        "DWORD"
                    };
                    new_proto = Some(format!("{ret} {key}(void *, ...);"));
                }
            }
            let Some(proof) = proof else { continue };
            let blocked = if proof == "arg-independent" {
                blocked_excl(&s.evidence, &["conflict", "split"])
            } else {
                blocked_excl(&s.evidence, &["conflict"])
            };
            if agree_n(&s.evidence) != 0
                || nand_agree_n(&s.evidence) != 0
                || (proof == "arg-independent"
                    && (noargc_n(&s.evidence) != 0
                        || nand_noargc_n(&s.evidence) != 0))
                || blocked
            {
                held.retain(|h| {
                    !(h.get("module").and_then(|v| v.as_str()) == Some(&module)
                        && h.get("export").and_then(|v| v.as_str()) == Some(&key))
                });
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("proof", Json::str(proof)),
                    ("reason", Json::str("site-or-block-evidence")),
                ]));
                continue;
            }
            let donor_argcs = donor_positive(results, &module, &key);
            if donor_argcs.len() == 1 {
                held.retain(|h| {
                    !(h.get("module").and_then(|v| v.as_str()) == Some(&module)
                        && h.get("export").and_then(|v| v.as_str()) == Some(&key))
                });
                held.push(obj(vec![
                    ("module", Json::str(&module)),
                    ("export", Json::str(&key)),
                    ("mechanism", Json::str(MECH)),
                    ("proof", Json::str(proof)),
                    ("reason", Json::str("usable-donor-fixed-contract")),
                    (
                        "donor_argcs",
                        jarr_i64(&donor_argcs.iter().copied().collect::<Vec<_>>()),
                    ),
                ]));
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(MECH)),
                ("proof", Json::str(proof)),
                ("old_prototype", jopt_str(&s.proto)),
                ("new_prototype", jopt_str(&new_proto)),
                ("old_tier", jopt_str(&s.confidence)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(TAG)])),
            ]));
            promote_medium(
                results,
                &module,
                &key,
                s.evidence.clone(),
                TAG,
                new_proto,
            );
            held.retain(|h| {
                !(h.get("module").and_then(|v| v.as_str()) == Some(&module)
                    && h.get("export").and_then(|v| v.as_str()) == Some(&key))
            });
        }
    }
    let stats = stats_for(MECH, &changes, &held);
    (changes, held, stats)
}
