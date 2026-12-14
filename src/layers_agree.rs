//! Agreement layers: Rust port of `layers/retdec.py`,
//! `layers/ghidra.py`, `layers/layer_agreement.py`,
//! `extract/void_sig_r7d.py` (annotation), the retdec guards
//! (`retdec_guard_r6b.py` + `retdec_guard_r7.py` production arms)
//! and `layers/callsite_consensus.py`.
//!
//! Results/analyses are the Python dict shapes as [`Json`].

use crate::infer::{evidence_of, farr, fb, fi, fs, obj, set_evidence, sorted_keys};
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeSet, HashMap, HashSet};

pub type MeasuredArgc = HashMap<(String, String), i64>;
pub type VetoSet = HashSet<(String, String)>;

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

pub fn owncode_map<'a>(analyses: &'a [Json]) -> HashMap<(String, String), &'a Json> {
    let mut out = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(oc) = a.get("owncode") {
            for (k, own) in oc.fields() {
                out.insert((mod_.clone(), k.clone()), own);
            }
        }
    }
    out
}

pub fn count_params_fallback(prototype: &str) -> Option<i64> {
    if prototype.is_empty() {
        return None;
    }
    let i = prototype.find('(')?;
    let j = prototype.rfind(')')?;
    if j <= i {
        return None;
    }
    let inner = prototype[i + 1..j].trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    let mut depth = 0i32;
    let mut n = 1i64;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => n += 1,
            _ => {}
        }
    }
    Some(n)
}

/// `_parse_filed_argc` (ghidra/retdec/layer_agreement form).
pub fn parse_filed_argc(entry: &Json) -> Option<i64> {
    let proto = fs(entry, "prototype").unwrap_or("");
    let (_r, _t, argc) = parse_prototype(proto.trim_end_matches(';'));
    match argc {
        Some(a) => Some(a as i64),
        None => count_params_fallback(proto),
    }
}

pub(crate) fn blocked_evidence(entry: &Json) -> bool {
    evidence_of(entry)
        .iter()
        .any(|t| BLOCK_SUBSTRINGS.iter().any(|b| t.contains(b)))
}

fn promote(results: &mut Json, mod_: &str, key: &str, tag: &str) {
    if let Some(e) = results.get_mut(mod_).and_then(|m| m.get_mut(key)) {
        let mut ev = evidence_of(e);
        if !ev.iter().any(|t| t == tag) {
            ev.push(tag.to_string());
        }
        e.set("sig_confidence", Json::str("medium"));
        set_evidence(e, ev);
    }
}

// ---------------------------------------------------------------------------
// retdec guard (r6b + r7 production arms)
// ---------------------------------------------------------------------------

fn indirect_live_regs(own: Option<&Json>) -> BTreeSet<i64> {
    let mut live = BTreeSet::new();
    let own = match own {
        Some(o) => o,
        None => return live,
    };
    for entry in farr(own, "call_live") {
        let arr = match entry.as_arr() {
            Some(a) if a.len() >= 2 => a,
            _ => continue,
        };
        if !matches!(arr[0], Json::Null) {
            continue;
        }
        if let Some(regs) = arr[1].as_arr() {
            for r in regs {
                if let Some(v) = r.as_i64() {
                    live.insert(v);
                }
            }
        }
    }
    live
}

/// `retdec_promotion_blocked_r7` -> (blocked, reason).
pub fn retdec_promotion_blocked_r7(
    filed: Option<i64>,
    retdec: Option<i64>,
    own: Option<&Json>,
    ghidra_used: Option<i64>,
    measured: Option<i64>,
) -> (bool, &'static str) {
    let (filed, retdec) = match (filed, retdec) {
        (Some(f), Some(r)) => (f, r),
        _ => return (false, ""),
    };
    if retdec != filed {
        return (false, "");
    }
    if let Some(m) = measured {
        if m > filed {
            return (true, "measured-arity-r8");
        }
    }
    // Arm P.
    if let Some(o) = own {
        if let Some(pt) = fi(o, "passthrough_argc") {
            if pt > filed {
                return (true, "passthrough-r7");
            }
        }
    }
    // r6b G3' with require_ghidra=True.
    let mut arm: Option<&'static str> = None;
    if let Some(o) = own {
        if let Some(pt) = fi(o, "passthrough_argc") {
            if pt > filed {
                arm = Some("passthrough+ghidra");
            }
        }
    }
    if arm.is_none() {
        for reg in indirect_live_regs(own) {
            if (0..=3).contains(&reg) && reg >= filed {
                arm = Some("jumpthrough+ghidra");
                break;
            }
        }
    }
    if let Some(arm) = arm {
        if let Some(g) = ghidra_used {
            if g > filed {
                return (true, arm);
            }
        }
    }
    (false, "")
}

// ---------------------------------------------------------------------------
// layers/retdec.py
// ---------------------------------------------------------------------------

pub const RETDEC_TAG: &str = "layers:retdec-analyzer:agree";

fn retdec_fires(
    own: Option<&Json>,
    entry: &Json,
    retdec_argc: Option<i64>,
    ghidra_used: Option<i64>,
    measured: Option<i64>,
) -> bool {
    let retdec_argc = match retdec_argc {
        Some(v) => v,
        None => return false,
    };
    if fs(entry, "sig_confidence") != Some("low") {
        return false;
    }
    if fs(entry, "export_kind") == Some("data") {
        return false;
    }
    if blocked_evidence(entry) {
        return false;
    }
    let filed = parse_filed_argc(entry);
    if filed != Some(retdec_argc) {
        return false;
    }
    let (blocked, _) =
        retdec_promotion_blocked_r7(filed, Some(retdec_argc), own, ghidra_used, measured);
    if blocked {
        return false;
    }
    let own = match own {
        Some(o) if o.truthy() => o,
        _ => return false,
    };
    if fs(own, "wrapper_shape").unwrap_or("none") != "none" {
        return false;
    }
    if fi(own, "argc").is_none() {
        return false;
    }
    true
}

pub fn apply_retdec_agreement_rule(
    results: &mut Json,
    analyses: &[Json],
    retdec_argc: &Json,
    ghidra_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let mlow = mod_.to_lowercase();
        let mod_map = retdec_argc.get(&mlow).cloned().unwrap_or(Json::Obj(vec![]));
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let rv = match mod_map.get(&key) {
                Some(v) => v.clone(),
                None => continue,
            };
            if veto.contains(&(mlow.clone(), key.clone())) {
                continue;
            }
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            let own = owncode.get(&(mlow.clone(), key.clone())).copied();
            let g_used = ghidra_argc
                .and_then(|g| g.get(&mlow))
                .and_then(|m| m.get(&key))
                .and_then(|e| fi(e, "argc_used"));
            let measured = measured_argc.and_then(|m| m.get(&(mlow.clone(), key.clone())).copied());
            if !retdec_fires(own, &entry, rv.as_i64(), g_used, measured) {
                continue;
            }
            promote(results, &mod_, &key, RETDEC_TAG);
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
                ("tags_added", Json::Arr(vec![Json::str(RETDEC_TAG)])),
                ("retdec_argc", rv),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// layers/ghidra.py (V1 wired; V2 kept for parity)
// ---------------------------------------------------------------------------

pub const GHIDRA_TAG: &str = "layers:ghidra-analyzer:agree";
pub const GHIDRA_ALIAS_TAG: &str = "layers:ghidra-analyzer:agree-alias";
pub const GHIDRA_STUB_TAG: &str = "layers:ghidra-analyzer:agree-stub";

fn forwarding_veto(own: Option<&Json>, filed: Option<i64>, measured: Option<i64>) -> bool {
    if let (Some(m), Some(f)) = (measured, filed) {
        if m > f {
            return true;
        }
    }
    let (filed, own) = match (filed, own) {
        (Some(f), Some(o)) if o.truthy() => (f, o),
        _ => return false,
    };
    matches!(fi(own, "passthrough_argc"), Some(pt) if pt > filed)
}

pub(crate) fn ghidra_admit(own: Option<&Json>, entry: &Json) -> Option<&'static str> {
    if fs(entry, "sig_confidence") != Some("low") {
        return None;
    }
    if fs(entry, "export_kind") == Some("data") {
        return None;
    }
    if blocked_evidence(entry) {
        return None;
    }
    let own = own.filter(|o| o.truthy())?;
    let shape = fs(own, "wrapper_shape").unwrap_or("none");
    match shape {
        "none" => {
            if fi(own, "argc").is_some() {
                Some("V1")
            } else {
                None
            }
        }
        "tailcall-alias" => {
            if fi(own, "alias_argc").is_some() {
                Some("alias")
            } else {
                None
            }
        }
        "stub" => {
            if fi(own, "argc").is_none() {
                Some("stub")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn stub_live_matches(own: &Json, filed: i64) -> bool {
    if filed < 1 {
        return false;
    }
    let calls: BTreeSet<i64> = farr(own, "call_targets")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    // Python: len(set(calls)) != 1 (non-int entries count too, but
    // call_targets are ints by construction).
    if calls.len() != 1 {
        return false;
    }
    let mut live: BTreeSet<i64> = farr(own, "live_at_call")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if live.is_empty() {
        for pair in farr(own, "call_live") {
            if let Some(arr) = pair.as_arr() {
                if let Some(regs) = arr.get(1).and_then(|r| r.as_arr()) {
                    live.extend(regs.iter().filter_map(|v| v.as_i64()));
                }
            }
        }
    }
    if !(0..filed).all(|r| live.contains(&r)) {
        return false;
    }
    for extra in live.iter().copied().filter(|r| *r >= filed) {
        if !(filed..extra).any(|h| !live.contains(&h)) {
            return false;
        }
    }
    true
}

pub fn apply_ghidra_agreement_rule(
    results: &mut Json,
    analyses: &[Json],
    ghidra: &Json,
    variant: &str,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let mlow = mod_.to_lowercase();
        let mod_map = ghidra.get(&mlow).cloned().unwrap_or(Json::Obj(vec![]));
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let grow = match mod_map.get(&key) {
                Some(v) => v.clone(),
                None => continue,
            };
            if veto.contains(&(mlow.clone(), key.clone())) {
                continue;
            }
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            let own = owncode.get(&(mlow.clone(), key.clone())).copied();
            let admitted = match ghidra_admit(own, &entry) {
                Some(a) => a,
                None => continue,
            };
            let filed = parse_filed_argc(&entry);
            let measured = measured_argc.and_then(|m| m.get(&(mlow.clone(), key.clone())).copied());
            if forwarding_veto(own, filed, measured) {
                continue;
            }
            let g_argc = match fi(&grow, "argc_used") {
                Some(v) => v,
                None => continue,
            };
            if grow.get("decompile_ok") == Some(&Json::Bool(false)) {
                continue;
            }
            let (tag, rec_variant) = if variant == "V2" {
                if admitted != "V1" || Some(g_argc) != own.and_then(|o| fi(o, "argc")) {
                    continue;
                }
                (GHIDRA_TAG, "V2")
            } else if admitted == "V1" {
                if Some(g_argc) != filed {
                    continue;
                }
                (GHIDRA_TAG, "V1")
            } else if admitted == "alias" {
                if Some(g_argc) != filed
                    || Some(g_argc) != own.and_then(|o| fi(o, "alias_argc"))
                {
                    continue;
                }
                (GHIDRA_ALIAS_TAG, "alias")
            } else if admitted == "stub" {
                let f = match filed {
                    Some(f) => f,
                    None => continue,
                };
                if g_argc != f || !stub_live_matches(own.unwrap(), f) {
                    continue;
                }
                (GHIDRA_STUB_TAG, "stub")
            } else {
                continue;
            };
            promote(results, &mod_, &key, tag);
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
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("ghidra_argc", Json::int(g_argc)),
                ("variant", Json::str(rec_variant)),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// layers/layer_agreement.py
// ---------------------------------------------------------------------------


/// Own-engine signature gate (default on; `WINCE_OWN_SIG_GATE=0`
/// disables): where Ghidra full mode would supply an ANALYSIS
/// signature (argc_sig/sig_source from auto-analysis, not
/// reproducible by a targeted decompiler), an agreement of
/// witnesses the tool derives itself from the image substitutes
/// -- targeted decompiler argc_used, RetDec argc, exact owncode
/// live-register sets, pseudo-execution consumption.  Measured
/// 2026-12-14: targeted-only + own gate keeps usable 7,498/7,498
/// with zero demotions (one return-type prototype difference,
/// twin-inconsistent in the full-mode baseline); with full mode
/// present it changes no prototype or tier.  See
/// remeasure/push-clean/perf/ghidra-swap/report.md.
pub fn own_sig_gate_enabled() -> bool {
    std::env::var("WINCE_OWN_SIG_GATE")
        .map(|v| v != "0")
        .unwrap_or(true)
}

pub const LAYER_AGREEMENT_TAG: &str = "layers:ghidra-retdec-agree-new";

fn live_regs(own: &Json) -> BTreeSet<i64> {
    let mut live: BTreeSet<i64> = farr(own, "live_at_call")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if live.is_empty() {
        for pair in farr(own, "call_live") {
            if let Some(arr) = pair.as_arr() {
                if let Some(regs) = arr.get(1).and_then(|r| r.as_arr()) {
                    live.extend(regs.iter().filter_map(|v| v.as_i64()));
                }
            }
        }
    }
    live
}

fn build_prototype_la(name: &str, argc: i64, own: &Json) -> String {
    let ret = if !fb(own, "returns_value") {
        "void"
    } else if fb(own, "returns_ptr") {
        "LPVOID"
    } else {
        "DWORD"
    };
    let deref: BTreeSet<i64> = farr(own, "arg_deref")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    let args: Vec<String> = (0..argc)
        .map(|i| {
            if deref.contains(&i) {
                format!("LPVOID a{i}")
            } else {
                format!("DWORD a{i}")
            }
        })
        .collect();
    format!("{ret} {name}({});", args.join(", "))
}

fn layer_agreement_fires(
    own: Option<&Json>,
    entry: &Json,
    ghidra: Option<&Json>,
    retdec_argc: Option<i64>,
    measured: Option<i64>,
) -> Option<i64> {
    let own = own?;
    let ghidra = ghidra?;
    let retdec_argc = retdec_argc?;
    if !matches!(fs(entry, "sig_confidence"), Some("low") | Some("none")) {
        return None;
    }
    if fs(entry, "export_kind") == Some("data") {
        return None;
    }
    if blocked_evidence(entry) {
        return None;
    }
    if parse_filed_argc(entry) != Some(0) {
        return None;
    }
    if ghidra.get("decompile_ok") == Some(&Json::Bool(false)) {
        return None;
    }
    let g_used = fi(ghidra, "argc_used")?;
    if retdec_argc != g_used {
        return None;
    }
    let n = g_used;
    // A committed ANALYSIS signature can now only arrive via a
    // user-supplied --ghidra-argc map: internal derivation is
    // targeted-only (no Java full mode), so on the default path
    // the own-engine gate below is what fires.
    let analysis_sig = fs(ghidra, "sig_source") == Some("ANALYSIS")
        && fs(ghidra, "ghidra_mode") != Some("targeted")
        && fi(ghidra, "argc_sig") == Some(g_used);
    if !analysis_sig {
        // Own-engine substitute for the ANALYSIS signature: the
        // targeted decompiler and RetDec agree on n (checked
        // above), and owncode's live-at-call set is exactly the
        // argument prefix 0..n-1 -- no further argument register
        // is live at the sole call, which is what a committed
        // n-parameter prototype asserts -- and no argument at or
        // beyond n is read before written.
        if !own_sig_gate_enabled() {
            return None;
        }
        let live = live_regs(own);
        if live != (0..n).collect::<BTreeSet<i64>>() {
            return None;
        }
        let rbw: BTreeSet<i64> = farr(own, "rbw_regs")
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        if rbw.iter().any(|r| *r >= n) {
            return None;
        }
    }
    if n < 1 {
        return None;
    }
    if fi(own, "argc").is_some() {
        return None;
    }
    if fs(own, "wrapper_shape").unwrap_or("none") != "none" {
        return None;
    }
    if fb(own, "is_stub") || fb(own, "marshal_shape") {
        return None;
    }
    let calls: BTreeSet<i64> = farr(own, "call_targets")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if calls.len() != 1 {
        return None;
    }
    let live = live_regs(own);
    if !(0..n).all(|r| live.contains(&r)) {
        return None;
    }
    if let Some(pt) = fi(own, "passthrough_argc") {
        if pt > n {
            return None;
        }
    }
    if let Some(m) = measured {
        if m > n {
            return None;
        }
    }
    if own.get("returns_value").is_none()
        || matches!(own.get("returns_value"), Some(Json::Null))
    {
        return None;
    }
    Some(n)
}

pub fn apply_ghidra_retdec_agreement_rule(
    results: &mut Json,
    analyses: &[Json],
    ghidra_argc: &Json,
    retdec_argc: &Json,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let mlow = mod_.to_lowercase();
        let gmap = ghidra_argc.get(&mlow).cloned().unwrap_or(Json::Obj(vec![]));
        let rmap = retdec_argc.get(&mlow).cloned().unwrap_or(Json::Obj(vec![]));
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let (grow, rval) = match (gmap.get(&key), rmap.get(&key)) {
                (Some(g), Some(r)) => (g.clone(), r.clone()),
                _ => continue,
            };
            if veto.contains(&(mlow.clone(), key.clone())) {
                continue;
            }
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            let own = owncode.get(&(mlow.clone(), key.clone())).copied();
            let measured = measured_argc.and_then(|m| m.get(&(mlow.clone(), key.clone())).copied());
            let n = match layer_agreement_fires(
                own,
                &entry,
                Some(&grow),
                rval.as_i64(),
                measured,
            ) {
                Some(n) => n,
                None => continue,
            };
            let old_proto = entry.get("prototype").cloned().unwrap_or(Json::Null);
            let new_proto = build_prototype_la(&key, n, own.unwrap());
            let old_tier = fs(&entry, "sig_confidence").unwrap_or("").to_string();
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                let mut ev = evidence_of(e);
                if !ev.iter().any(|t| t == LAYER_AGREEMENT_TAG) {
                    ev.push(LAYER_AGREEMENT_TAG.to_string());
                }
                e.set("prototype", Json::str(&new_proto));
                e.set("sig_confidence", Json::str("medium"));
                e.set("sig_source", Json::str("inferred"));
                set_evidence(e, ev);
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("old_prototype", old_proto),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", Json::str(&old_tier)),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(LAYER_AGREEMENT_TAG)])),
                ("ghidra_argc", Json::int(n)),
                ("retdec_argc", Json::int(n)),
                ("agreed_argc", Json::int(n)),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// void_sig_r7d annotation
// ---------------------------------------------------------------------------

pub const VOID_SIG_TAG: &str = "layers:ghidra-analyzer:void-sig";

// Full-mode void signatures are no longer derived internally
// (no Java Ghidra); this annotation only fires for entries in
// a user-supplied --ghidra-argc map.  On the default path the
// own-engine zero witness in final_witness substitutes for
// the tag, and the tag's absence is a provenance difference
// only (918 annotations in the full-mode baseline).

pub fn is_void_signature(entry: Option<&Json>) -> bool {
    let entry = match entry {
        Some(e @ Json::Obj(_)) => e,
        _ => return false,
    };
    if fs(entry, "ghidra_mode") != Some("full") {
        return false;
    }
    if !matches!(fs(entry, "sig_source"), Some("ANALYSIS") | Some("IMPORTED")) {
        return false;
    }
    if fi(entry, "argc_sig") != Some(0) {
        return false;
    }
    fi(entry, "argc_used") == Some(0)
}

pub fn annotate_void_signatures(results: &mut Json, ghidra_map: &Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let mlow = mod_.to_lowercase();
        let mod_map = ghidra_map.get(&mlow).cloned().unwrap_or(Json::Obj(vec![]));
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let grow = mod_map.get(&key).cloned();
            if !is_void_signature(grow.as_ref()) {
                continue;
            }
            let record = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if fs(&record, "export_kind") == Some("data") {
                continue;
            }
            let mut ev = evidence_of(&record);
            if !ev.iter().any(|t| t == VOID_SIG_TAG) {
                ev.push(VOID_SIG_TAG.to_string());
                if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                    set_evidence(e, ev);
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                (
                    "sig_source",
                    grow.as_ref()
                        .and_then(|g| g.get("sig_source").cloned())
                        .unwrap_or(Json::Null),
                ),
                (
                    "filed_argc",
                    parse_filed_argc(&record).map(Json::int).unwrap_or(Json::Null),
                ),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// layers/callsite_consensus.py
// ---------------------------------------------------------------------------

pub const CS_TAG_B1: &str = "layers:callsite-consensus:noargc";
pub const CS_TAG_B2: &str = "layers:callsite-consensus:sealed-sites";

const CS_BLOCK: &[&str] = &[
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "qemu:arity-measured-",
    "qemu:arity-capacity-",
];

fn tag_n(evidence: &[String], suffix: &str) -> i64 {
    // ^callsites:(\d+)-<suffix>$
    let mut best = 0i64;
    for t in evidence {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(num) = rest.strip_suffix(suffix) {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    best = best.max(num.parse().unwrap_or(0));
                }
            }
        }
    }
    best
}

/// {(target_dll_lower, target_key): [(caller_module, site)]} with
/// ordinal remap (callsite_consensus._sites_by_target).
pub fn sites_by_target<'a>(
    analyses: &'a [Json],
) -> HashMap<(String, String), Vec<(String, &'a Json)>> {
    let mut by_dll_ord: HashMap<(String, i64), String> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let (Some(ord), Some(key)) = (fi(e, "ordinal"), fs(e, "key")) {
                by_dll_ord.insert((mod_.clone(), ord), key.to_string());
            }
        }
    }
    let mut out: HashMap<(String, String), Vec<(String, &Json)>> = HashMap::new();
    for a in analyses {
        let caller = fs(a, "module").unwrap_or("").to_lowercase();
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            let mut key = fs(cs, "target_key").unwrap_or("").to_string();
            if dll.is_empty() || key.is_empty() {
                continue;
            }
            if let Some(rest) = key.strip_prefix("Ordinal_") {
                if let Ok(ordinal) = rest.parse::<i64>() {
                    if let Some(k) = by_dll_ord.get(&(dll.clone(), ordinal)) {
                        key = k.clone();
                    }
                }
            }
            out.entry((dll, key)).or_default().push((caller.clone(), cs));
        }
    }
    out
}

pub fn apply_callsite_consensus(
    results: &mut Json,
    analyses: &[Json],
) -> (Vec<Json>, Vec<Json>, Json) {
    let owncode = owncode_map(analyses);
    let sites_map = sites_by_target(analyses);
    let mut twin_argc: HashMap<String, BTreeSet<i64>> = HashMap::new();
    for (mod_, mod_out) in results.fields() {
        let _ = mod_;
        for (key, entry) in mod_out.fields() {
            if matches!(fs(entry, "sig_confidence"), Some("medium") | Some("high")) {
                let proto = fs(entry, "prototype").unwrap_or("");
                let (_r, _t, argc) = parse_prototype(proto.trim_end_matches(';'));
                if let Some(a) = argc {
                    if a > 0 {
                        twin_argc.entry(key.clone()).or_default().insert(a as i64);
                    }
                }
            }
        }
    }
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let mut by_mechanism: Vec<(String, i64)> = Vec::new();
    for mod_ in sorted_keys(results) {
        let mlow = mod_.to_lowercase();
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if fs(&entry, "sig_confidence") != Some("low") {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            let evidence = evidence_of(&entry);
            if evidence
                .iter()
                .any(|t| CS_BLOCK.iter().filter(|b| **b != "conflict").any(|b| t.contains(b)))
            {
                continue;
            }
            let proto = fs(&entry, "prototype").unwrap_or("").to_string();
            let (_ret, _types, filed) = parse_prototype(proto.trim_end_matches(';'));
            let filed = filed.map(|a| a as i64);
            let sites = sites_map
                .get(&(mlow.clone(), key.clone()))
                .cloned()
                .unwrap_or_default();
            let callers: BTreeSet<String> = sites.iter().map(|(c, _)| c.clone()).collect();
            let own = owncode.get(&(mlow.clone(), key.clone())).copied();
            let mut mechanism: Option<&'static str> = None;
            let mut new_proto = proto.clone();
            let mut tag = "";
            let n_noargc = tag_n(&evidence, "-noargc");
            if proto == format!("void *{key}(void);")
                && n_noargc >= 3
                && tag_n(&evidence, "-agree") == 0
                && crate::infer::stream_entry_verb(&key).is_none()
            {
                if callers.len() < 2 && n_noargc < 8 {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("noargc-consensus")),
                        ("reason", Json::str("single-caller-module")),
                        ("sites", Json::int(n_noargc)),
                    ]));
                    continue;
                }
                if own.map(|o| !farr(o, "rbw_regs").is_empty()).unwrap_or(false) {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("noargc-consensus")),
                        ("reason", Json::str("body-reads-args")),
                        ("sites", Json::int(n_noargc)),
                    ]));
                    continue;
                }
                if twin_argc.get(&key).map(|s| !s.is_empty()).unwrap_or(false) {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("noargc-consensus")),
                        ("reason", Json::str("twin-argc-positive")),
                        ("sites", Json::int(n_noargc)),
                    ]));
                    continue;
                }
                let ret = if evidence.iter().any(|t| t == "owncode:no-retval") {
                    "void"
                } else {
                    "DWORD"
                };
                new_proto = format!("{ret} {key}(void);");
                mechanism = Some("noargc-consensus");
                tag = CS_TAG_B1;
            } else if evidence
                .iter()
                .any(|t| t == "r6:p6:sealed-vs-sites-conflict")
                && matches!(filed, Some(f) if (1..=4).contains(&f))
                && crate::infer::stream_entry_verb(&key).is_none()
            {
                let filed = filed.unwrap();
                let n_agree = tag_n(&evidence, "-agree");
                if n_agree < 3 {
                    continue;
                }
                let agreeing: Vec<&(String, &Json)> =
                    sites.iter().filter(|(_, s)| fi(s, "argc").is_some()).collect();
                let agree_callers: BTreeSet<&String> =
                    agreeing.iter().map(|(c, _)| c).collect();
                let top = (filed - 1).to_string();
                let deliberate = agreeing
                    .iter()
                    .filter(|(_, s)| {
                        s.get("arg_strong")
                            .and_then(|m| m.get(&top))
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                            || s.get("arg_consts")
                                .and_then(|m| m.get(&top))
                                .map(|v| v.truthy())
                                .unwrap_or(false)
                    })
                    .count();
                if agree_callers.len() < 2 && n_agree < 8 {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("sealed-sites")),
                        ("reason", Json::str("single-caller-module")),
                        ("sites", Json::int(n_agree)),
                    ]));
                    continue;
                }
                if n_agree < 10
                    && (agreeing.is_empty()
                        || (deliberate as f64) / (agreeing.len() as f64) < 0.5)
                {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_)),
                        ("export", Json::str(&key)),
                        ("mechanism", Json::str("sealed-sites")),
                        ("reason", Json::str("top-setup-not-deliberate")),
                        ("sites", Json::int(n_agree)),
                        ("deliberate", Json::int(deliberate as i64)),
                        ("agreeing_sites", Json::int(agreeing.len() as i64)),
                    ]));
                    continue;
                }
                mechanism = Some("sealed-sites-consensus");
                tag = CS_TAG_B2;
            }
            let mechanism = match mechanism {
                Some(m) => m,
                None => continue,
            };
            let mut ev = evidence.clone();
            if !ev.iter().any(|t| t == tag) {
                ev.push(tag.to_string());
            }
            let sites_n = if mechanism == "noargc-consensus" {
                n_noargc
            } else {
                tag_n(&ev, "-agree")
            };
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str(mechanism)),
                ("old_prototype", Json::str(&proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("sites", Json::int(sites_n)),
                ("caller_modules", Json::int(callers.len() as i64)),
            ]));
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("prototype", Json::str(&new_proto));
                e.set("sig_confidence", Json::str("medium"));
                e.set("sig_source", Json::str("inferred"));
                set_evidence(e, ev);
            }
            match by_mechanism.iter_mut().find(|(k, _)| k == mechanism) {
                Some((_, c)) => *c += 1,
                None => by_mechanism.push((mechanism.to_string(), 1)),
            }
        }
    }
    let stats = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(changes.len() as i64)),
        ("held", Json::int(held.len() as i64)),
        (
            "by_mechanism",
            Json::Obj(
                by_mechanism
                    .into_iter()
                    .map(|(k, v)| (k, Json::int(v)))
                    .collect(),
            ),
        ),
        ("source", Json::str("internal-derivation")),
    ]);
    (changes, held, stats)
}
