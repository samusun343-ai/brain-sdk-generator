//! Joint fixpoint: Rust port of `extract/joint_fixpoint.py`
//! (graph / SCC solve / decide), `extract/joint_fresh.py`
//! (fresh adapter + BinDiff matches + pass driver),
//! `extract/joint_proto_r6c.py` (validation gate), and the
//! `extract/linked.py` helpers they consume (build_index,
//! resolve_target, wrapper_disqualifies_tools, l1_type_clues,
//! ret-kind classification, ret-written / PE-forwarder targets,
//! dispute test).

use crate::infer::{
    apply_forwarder_rename, evidence_of, f, farr, fb, fi, forwarder_rename_map,
    fs, ints, norm_type, obj, opt_str, resolve_ordinal_key, set_evidence,
    Counter, POINTER_LIKE,
};
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub type Key = (String, String);

// ---------------------------------------------------------------------------
// linked.py helpers
// ---------------------------------------------------------------------------

pub fn build_index(inference: &Json) -> BTreeMap<Key, Json> {
    let mut index = BTreeMap::new();
    for (module, exports) in inference.fields() {
        for (name, record) in exports.fields() {
            index.insert((module.to_lowercase(), name.clone()), record.clone());
        }
    }
    index
}

pub fn resolve_target(
    target: Option<&str>,
    ordinal_map: &BTreeMap<String, BTreeMap<String, String>>,
) -> Option<Key> {
    // re.match(r"(.+?)!#?(.+)$", target or "")
    let target = target.unwrap_or("");
    let bang = target.find('!')?;
    if bang == 0 {
        return None;
    }
    let module = target[..bang].to_lowercase();
    let mut key = &target[bang + 1..];
    if let Some(rest) = key.strip_prefix('#') {
        key = rest;
    }
    if key.is_empty() {
        return None;
    }
    if key.chars().all(|c| c.is_ascii_digit()) {
        let name = ordinal_map.get(&module).and_then(|m| m.get(key))?;
        return Some((module, name.clone()));
    }
    Some((module, key.to_string()))
}

fn is_thunk(record: &Json) -> bool {
    evidence_of(record)
        .iter()
        .any(|e| e.starts_with("owncode:thunk-"))
}

pub fn wrapper_disqualifies_tools(record: &Json) -> bool {
    let evidence = evidence_of(record);
    if evidence.iter().any(|e| e == "r6:p1:tools-disqualified") {
        return true;
    }
    evidence.iter().any(|e| {
        e.starts_with("owncode:thunk-")
            || e.starts_with("owncode:tailcall-alias")
            || e.starts_with("owncode:stub")
    })
}

/// l1_type_clues -> (clues (aspect,kind)->weight, conflict)
pub fn l1_type_clues(record: &Json) -> (BTreeMap<(String, String), f64>, bool) {
    let evidence = evidence_of(record);
    let thunk = is_thunk(record);
    let mut per_aspect: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    let put = |per: &mut BTreeMap<String, BTreeMap<String, f64>>,
                   aspect: &str,
                   kind: &str,
                   weight: f64,
                   max_only: bool| {
        let entry = per
            .entry(aspect.to_string())
            .or_default()
            .entry(kind.to_string())
            .or_insert(0.0);
        *entry = if max_only { entry.max(weight) } else { weight };
    };
    for e in &evidence {
        if e == "owncode:no-retval" && !thunk {
            put(&mut per_aspect, "ret", "void", 1.0, false);
        } else if e == "retval:checked-null" {
            put(&mut per_aspect, "ret", "nullable-ptr", 1.0, false);
        } else if e == "retval:used-ptr" {
            put(&mut per_aspect, "ret", "ptr", 1.0, false);
        } else if e == "retval:stored" || e == "retval:returned" {
            put(&mut per_aspect, "ret", "value", 0.5, true);
        } else if e.starts_with("ir:function-retval-written:const:") {
            put(&mut per_aspect, "ret", "const", 1.0, false);
        } else if e.starts_with("ir:function-retval-written:load") {
            put(&mut per_aspect, "ret", "load", 0.5, true);
        } else if e == "owncode:deref-ptr" || e == "callsites:addr-literal" {
            put(&mut per_aspect, "arg?", "ptr", 1.0, false);
        } else if let Some(rest) = e.strip_prefix("ir:function-dataflow-r") {
            for (suffix, kind) in [
                ("-deref", "ptr"),
                ("-nullcmp", "nullable-ptr"),
                ("-arith", "numeric"),
            ] {
                if let Some(num) = rest.strip_suffix(suffix) {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        let weight = if kind == "numeric" { 0.5 } else { 1.0 };
                        put(
                            &mut per_aspect,
                            &format!("arg{}", num.parse::<i64>().unwrap()),
                            kind,
                            weight,
                            true,
                        );
                    }
                }
            }
        }
    }
    let ret_group = |k: &str| match k {
        "void" => "void",
        "const" => "const",
        _ => "nonvoid",
    };
    let mut clues = BTreeMap::new();
    let mut conflict = false;
    for (aspect, kinds) in &per_aspect {
        if aspect == "ret" {
            let groups: BTreeSet<&str> = kinds.keys().map(|k| ret_group(k)).collect();
            if groups.len() > 1 {
                conflict = true;
                continue;
            }
        } else if (kinds.contains_key("ptr") || kinds.contains_key("nullable-ptr"))
            && kinds.contains_key("numeric")
        {
            conflict = true;
            continue;
        }
        for (kind, weight) in kinds {
            clues.insert((aspect.clone(), kind.clone()), *weight);
        }
    }
    (clues, conflict)
}

pub const KNOWN_INT_TYPES: [&str; 21] = [
    "BOOL", "DWORD", "UINT", "INT", "LONG", "ULONG", "HRESULT", "ATOM",
    "COLORREF", "LRESULT", "WPARAM", "LPARAM", "int", "long", "short",
    "char", "float", "double", "unsigned", "BYTE", "WORD",
];
// DWORD_PTR appended below via contains check helper.
fn known_int(t: &str) -> bool {
    KNOWN_INT_TYPES.contains(&t) || t == "DWORD_PTR"
}

pub fn ret_definite_class(t: Option<&str>) -> Option<&'static str> {
    let t = t?;
    let raw = t.trim();
    if raw == "void" {
        return Some("void");
    }
    if raw.ends_with('*') {
        return Some("ptr");
    }
    let base = norm_type(raw).replace("struct ", "").trim().to_string();
    if POINTER_LIKE.contains(&base.as_str()) {
        return Some("ptr");
    }
    if known_int(&base) {
        return Some("int");
    }
    None
}

pub fn ret_written_calls(record: &Json) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for e in evidence_of(record) {
        if let Some(rest) = e.strip_prefix("ir:function-retval-written:") {
            let kinds: Vec<&str> = rest.split(',').collect();
            for kind in &kinds {
                if let Some(t) = kind.strip_prefix("call:") {
                    out.push((t.to_string(), kinds.len() == 1));
                }
            }
        }
    }
    out
}

pub fn pe_forwarder_target(record: &Json) -> Option<String> {
    for e in evidence_of(record) {
        if let Some(rest) = e.strip_prefix("forwarder:") {
            return Some(rest.to_string());
        }
    }
    None
}

pub fn resolve_forwarder_target(
    target_str: &str,
    ordinal_map: &BTreeMap<String, BTreeMap<String, String>>,
) -> Option<Key> {
    // ^([^.]+)\.(.+)$
    let dot = target_str.find('.')?;
    if dot == 0 || dot + 1 >= target_str.len() {
        return None;
    }
    let mut module = target_str[..dot].to_lowercase();
    if !module.contains('.') {
        module += ".dll";
    }
    let key = &target_str[dot + 1..];
    if let Some(rest) = key.strip_prefix('#') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            let name = ordinal_map.get(&module).and_then(|m| m.get(rest))?;
            return Some((module, name.clone()));
        }
    }
    Some((module, key.to_string()))
}

pub fn has_dispute(record: &Json) -> bool {
    evidence_of(record).iter().any(|e| {
        e.contains("split")
            || (e.contains("disagree") && e.contains("argcount"))
            || e.starts_with("ir:body-overcount")
    })
}

// ---------------------------------------------------------------------------
// joint_fixpoint helpers
// ---------------------------------------------------------------------------

pub const MAX_ITERATIONS: usize = 50;
pub const MIN_BINDIFF_INSNS: i64 = 16;
const MAX_ARITY: i64 = 16;
const TAG_TWIN_ARITY: &str = "joint:fixpoint:twin-arity";
const TAG_TWIN_TYPE: &str = "joint:fixpoint:twin-type";
const TAG_CALLER_ARITY: &str = "joint:fixpoint:caller-arity";
const TAG_OWN_CALLER: &str = "joint:fixpoint:own-caller-agree";
const TAG_RET_FWD: &str = "joint:fixpoint:ret-fwd";
const TAG_FORWARD: &str = "joint:fixpoint:forward-shape";
const TAG_TWIN_RET: &str = "joint:fixpoint:twin-ret";

fn mode_correct_pin(index: &BTreeMap<Key, Json>, key: &Key, t: i64) -> bool {
    let rec = match index.get(key) {
        Some(r) if r.truthy() => r,
        _ => return false,
    };
    for e in evidence_of(rec) {
        for prefix in ["callsites:mode-correct-", "callsites:mode-correct-twin-"] {
            if let Some(rest) = e.strip_prefix(prefix) {
                if !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_digit())
                    && rest.parse::<i64>().unwrap() == t
                {
                    return true;
                }
            }
        }
    }
    false
}

const AW_MAP: [(&str, &str); 7] = [
    ("LPCWSTR", "LPCSTR"),
    ("LPWSTR", "LPSTR"),
    ("PCWSTR", "PCSTR"),
    ("PWSTR", "PSTR"),
    ("WCHAR", "CHAR"),
    ("wchar_t", "char"),
    ("LPWCSTR", "LPCSTR"),
];

fn strip_semi(proto: &str) -> &str {
    let proto = proto.trim();
    proto.strip_suffix(';').unwrap_or(proto)
}

/// _filed_shape -> (ret, types, names, name, varargs)
pub fn filed_shape(
    record: &Json,
) -> Option<(String, Vec<String>, Vec<String>, String, bool)> {
    let proto = strip_semi(fs(record, "prototype").unwrap_or(""));
    // \s*(.+?)\s+([^\s(]+)\s*\((.*)\)\s*$
    let s = proto.trim();
    if !s.ends_with(')') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut found: Option<(String, String, usize)> = None;
    for i in 0..bytes.len() {
        if bytes[i] != b'(' {
            continue;
        }
        let prefix = s[..i].trim_end();
        // trailing run of [^\s(]
        let mut j = prefix.len();
        while j > 0 {
            let c = prefix.as_bytes()[j - 1];
            if c.is_ascii_whitespace() || c == b'(' {
                break;
            }
            j -= 1;
        }
        if j == prefix.len() || j == 0 {
            continue;
        }
        let before = &prefix[..j];
        if !before.ends_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let ret_raw = before.trim();
        if ret_raw.is_empty() {
            continue;
        }
        found = Some((
            ret_raw.split_whitespace().collect::<Vec<_>>().join(" "),
            prefix[j..].to_string(),
            i,
        ));
        break;
    }
    let (mut ret, mut name, paren) = found?;
    if let Some(rest) = name.strip_prefix('*') {
        ret = format!("{ret} *").trim().to_string();
        name = rest.to_string();
    }
    let inner = s[paren + 1..s.len() - 1].trim();
    if inner.is_empty() || inner == "void" {
        return Some((ret, Vec::new(), Vec::new(), name, false));
    }
    let (_r, types, _a) = parse_prototype(s);
    let varargs = types.iter().any(|t| t == "...");
    let parts = split_top(inner);
    let mut names = Vec::new();
    for part in &parts {
        let part = part.trim();
        if part == "..." {
            names.push("...".to_string());
            continue;
        }
        let p = if part.ends_with(']') {
            match part.rfind('[') {
                Some(o) => part[..o].trim_end(),
                None => part,
            }
        } else {
            part
        };
        let b = p.as_bytes();
        let mut j = b.len();
        while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_') {
            j -= 1;
        }
        if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
            names.push(p[j..].to_string());
        } else {
            names.push(String::new());
        }
    }
    Some((ret, types, names, name, varargs))
}

fn split_top(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if ch == ',' && depth == 0 {
            out.push(cur.clone());
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

fn kind_of_type(t: Option<&str>) -> &'static str {
    let t = match t {
        Some(v) => v,
        None => return "unknown",
    };
    let raw = t.trim();
    if raw.contains('*') {
        return "ptr";
    }
    let base = norm_type(raw).replace("struct ", "").trim().to_string();
    if POINTER_LIKE.contains(&base.as_str()) {
        return "ptr";
    }
    if known_int(&base) {
        return "numeric";
    }
    "unknown"
}

fn is_generic_ptr(t: Option<&str>) -> bool {
    let t = match t {
        Some(v) => v,
        None => return false,
    };
    let mut base = t.trim();
    if let Some(stripped) = base.strip_suffix('*') {
        base = stripped.trim();
    }
    matches!(base.to_uppercase().as_str(), "LPVOID" | "VOID" | "PVOID")
}

fn ret_kind_of_type(t: Option<&str>) -> &'static str {
    match ret_definite_class(t) {
        Some(c @ ("void" | "ptr" | "int")) => c,
        _ => "unknown",
    }
}

fn aw_mapped_type(t: &str, target_is_a: bool) -> String {
    if target_is_a {
        for (w, a) in AW_MAP {
            if t.trim() == w {
                return a.to_string();
            }
        }
    } else {
        for (w, a) in AW_MAP {
            if t.trim() == a {
                return w.to_string();
            }
        }
    }
    t.to_string()
}

fn is_aw_pair(name_a: &str, name_b: &str) -> Option<(String, bool)> {
    if name_a.len() < 2 || name_b.len() < 2 {
        return None;
    }
    let (stem_a, last_a) = name_a.split_at(name_a.len() - 1);
    let (stem_b, last_b) = name_b.split_at(name_b.len() - 1);
    if stem_a == stem_b
        && ((last_a == "A" && last_b == "W") || (last_a == "W" && last_b == "A"))
    {
        return Some((stem_a.to_string(), last_a == "A"));
    }
    None
}

pub fn has_return_evidence(record: &Json) -> bool {
    let evidence = evidence_of(record);
    if evidence.iter().any(|e| e == "owncode:no-retval")
        && !wrapper_disqualifies_tools(record)
    {
        return true;
    }
    for e in &evidence {
        if matches!(
            e.as_str(),
            "retval:checked-null" | "retval:used-ptr" | "retval:stored"
                | "retval:returned"
        ) {
            return true;
        }
        if e.starts_with("ir:function-retval-written:const:")
            || e.starts_with("ir:function-retval-written:load")
        {
            return true;
        }
        for prefix in ["ir:context-retuse-nullcmp", "ir:context-retuse-returned"] {
            if let Some(rest) = e.strip_prefix(prefix) {
                if rest.is_empty()
                    || (rest.starts_with(':')
                        && rest[1..].chars().all(|c| c.is_ascii_digit())
                        && rest.len() > 1)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn own_argc(record: &Json) -> (Option<i64>, bool) {
    let mut values: BTreeSet<i64> = BTreeSet::new();
    let mut fwd_values: BTreeSet<i64> = BTreeSet::new();
    for e in evidence_of(record) {
        for prefix in ["owncode:prologue-", "owncode:tailcall-alias-"] {
            if let Some(rest) = e.strip_prefix(prefix) {
                if let Some(num) = rest.strip_suffix("args") {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        values.insert(num.parse().unwrap());
                    }
                }
            }
        }
        if let Some(rest) = e.strip_prefix("owncode:passthrough-fwd-") {
            if let Some(num) = rest.strip_suffix("args") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    fwd_values.insert(num.parse().unwrap());
                }
            }
        }
    }
    if values.len() > 1 {
        return (None, true);
    }
    let mut floor = values.iter().next().copied();
    if let Some(fwd) = fwd_values.iter().next() {
        floor = Some(match floor {
            None => *fwd,
            Some(v) => v.max(*fwd),
        });
    }
    (floor, false)
}

/// _l1_slot_kinds -> (slots pos->(kind,strong,deref), arg_ptr_hint, ret_kind, ret_strong)
fn l1_slot_kinds(
    record: &Json,
) -> (BTreeMap<i64, (String, bool, bool)>, bool, String, bool) {
    let evidence = evidence_of(record);
    let mut slots: BTreeMap<i64, (String, bool, bool)> = BTreeMap::new();
    let mut arg_ptr_hint = false;
    for e in &evidence {
        if let Some(rest) = e.strip_prefix("owncode:arg-deref-") {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                let pos: i64 = rest.parse().unwrap();
                let prev = slots.get(&pos);
                if prev.is_none() || prev.unwrap().0 != "ptr" {
                    slots.insert(pos, ("ptr".to_string(), true, true));
                }
                continue;
            }
        }
        let mut matched = false;
        if let Some(rest) = e.strip_prefix("ir:function-dataflow-r") {
            for (suffix, kind, strong, deref) in [
                ("-deref", "ptr", true, true),
                ("-nullcmp", "nullable-ptr", true, false),
                ("-arith", "numeric", false, false),
            ] {
                if let Some(num) = rest.strip_suffix(suffix) {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        matched = true;
                        let pos: i64 = num.parse().unwrap();
                        match slots.get(&pos).cloned() {
                            None => {
                                slots.insert(pos, (kind.to_string(), strong, deref));
                            }
                            Some(prev) if prev.0 == kind => {
                                slots.insert(
                                    pos,
                                    (kind.to_string(), prev.1 || strong, prev.2 || deref),
                                );
                            }
                            Some(prev) => {
                                if deref {
                                    slots.insert(pos, (kind.to_string(), strong, deref));
                                } else if prev.2 {
                                    // existing deref wins
                                } else {
                                    slots.insert(
                                        pos,
                                        ("conflict".to_string(), true, false),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        if !matched && (e == "owncode:deref-ptr" || e == "callsites:addr-literal") {
            arg_ptr_hint = true;
        }
    }
    let (clues, _conflict) = l1_type_clues(record);
    let mut ret_kind = "unknown".to_string();
    for ((aspect, kind), weight) in &clues {
        if aspect == "ret" && *weight >= 1.0 {
            ret_kind = match kind.as_str() {
                "void" => "void",
                "nullable-ptr" | "ptr" => "ptr",
                "const" => "int",
                _ => "unknown",
            }
            .to_string();
        }
    }
    if evidence.iter().any(|e| e == "retval:checked-null") {
        ret_kind = "ptr".to_string();
    }
    if evidence.iter().any(|e| {
        e.strip_prefix("ir:context-retuse-nullcmp")
            .map(|rest| {
                rest.is_empty()
                    || (rest.starts_with(':')
                        && rest.len() > 1
                        && rest[1..].chars().all(|c| c.is_ascii_digit()))
            })
            .unwrap_or(false)
    }) && ret_kind == "unknown"
    {
        ret_kind = "ptr".to_string();
    }
    let ret_strong = ret_kind != "unknown";
    (slots, arg_ptr_hint, ret_kind, ret_strong)
}

pub struct JointData {
    pub inference: Json,
    pub ordinal_map: BTreeMap<String, BTreeMap<String, String>>,
    /// Deduplicated (target, caller_module) import-site pairs.
    /// The only consumer (`import_callers`) folds sites into a
    /// per-target set of caller modules, so per-site Json
    /// records (~1.2M, the parent transient RSS peak) carry no
    /// information beyond this set; `n_import_sites` stats keep
    /// the raw site count.
    pub import_sites: std::collections::BTreeSet<(String, String)>,
    pub round8_targets: BTreeMap<String, Json>,
    pub v5_targets: BTreeMap<String, Json>,
    pub bindiff_matches: Vec<Json>,
    pub thunk_tags: Vec<(String, String, String)>,
    pub round8_index: HashMap<Key, Vec<i64>>,
}

fn caller_setup(
    data: &JointData,
    key: &Key,
) -> (Vec<i64>, BTreeMap<i64, f64>, usize) {
    let values: Vec<i64> = data.round8_index.get(key).cloned().unwrap_or_default();
    let mut hint_frac = BTreeMap::new();
    if let Some(target) = data.round8_targets.get(&format!("{}!{}", key.0, key.1)) {
        if let Some(hf) = target.get("hint_slot_frac") {
            for (slot, frac) in hf.fields() {
                if let (Ok(pos), Some(v)) = (slot.parse::<i64>(), frac.as_f64()) {
                    hint_frac.insert(pos, v);
                }
            }
        }
    }
    let n = values.len();
    (values, hint_frac, n)
}

fn v5_slot_votes(
    v5_targets: &BTreeMap<String, Json>,
    key: &Key,
) -> BTreeMap<i64, (bool, bool, bool)> {
    let mut out = BTreeMap::new();
    if let Some(target) = v5_targets.get(&format!("{}!{}", key.0, key.1)) {
        if let Some(per_arg) = target.get("per_arg") {
            for (slot, d) in per_arg.fields() {
                if let Ok(pos) = slot.parse::<i64>() {
                    out.insert(
                        pos,
                        (
                            fi(d, "strong_pointer_votes").unwrap_or(0) > 0,
                            fi(d, "strong_scalar_votes").unwrap_or(0) > 0,
                            fi(d, "lean_pointer_votes").unwrap_or(0) > 0,
                        ),
                    );
                }
            }
        }
    }
    out
}

fn detect_polymorphic(
    index: &BTreeMap<Key, Json>,
    round8_targets: &BTreeMap<String, Json>,
) -> BTreeSet<Key> {
    let mut risky = BTreeSet::new();
    for (key, target) in round8_targets {
        let (mod_name, name) = match key.split_once('!') {
            Some(v) => v,
            None => continue,
        };
        let k = (mod_name.to_lowercase(), name.to_string());
        if !index.contains_key(&k) {
            continue;
        }
        let mut hist: Vec<i64> = Vec::new();
        if let Some(h) = target.get("setup_argc_hist") {
            for (a, c) in h.fields() {
                if !a.is_empty() && a.chars().all(|ch| ch.is_ascii_digit()) {
                    hist.push(c.as_i64().unwrap_or(0));
                }
            }
        }
        let n_sites = fi(target, "n_sites").unwrap_or(0);
        let modal_agree = f(target, "modal_agree")
            .and_then(|v| v.as_f64())
            .unwrap_or(1.0);
        if n_sites >= 10 && modal_agree < 0.75 {
            let big = hist
                .iter()
                .filter(|c| **c as f64 >= 0.15 * (n_sites.max(1) as f64))
                .count();
            if big >= 2 {
                risky.insert(k);
            }
        }
    }
    risky
}

pub struct Graph {
    pub edges: Vec<(Key, Key, String)>,
    pub twins: BTreeMap<Key, Vec<Key>>,
    pub retfwd: BTreeMap<Key, Key>,
    pub forward: BTreeMap<Key, Key>,
    pub pe_targets: BTreeMap<Key, Key>,
    pub callers: BTreeMap<Key, Vec<(Option<String>, Option<String>)>>,
    pub polymorphic: BTreeSet<Key>,
    pub n_bindiff_edges: i64,
}

fn import_callers(
    index: &BTreeMap<Key, Json>,
    ordinal_map: &BTreeMap<String, BTreeMap<String, String>>,
    sites: &std::collections::BTreeSet<(String, String)>,
) -> BTreeMap<Key, BTreeSet<(Option<String>, Option<String>)>> {
    let mut out: BTreeMap<Key, BTreeSet<(Option<String>, Option<String>)>> =
        BTreeMap::new();
    for (target, caller_module) in sites {
        let target = resolve_target(Some(target), ordinal_map);
        let target = match target {
            Some(t) if index.contains_key(&t) => t,
            _ => continue,
        };
        out.entry(target)
            .or_default()
            .insert((Some(caller_module.clone()), None));
    }
    out
}

pub fn build_graph(
    index: &BTreeMap<Key, Json>,
    ordinal_map: &BTreeMap<String, BTreeMap<String, String>>,
    data: &JointData,
) -> Graph {
    let mut edges: BTreeSet<(Key, Key, String)> = BTreeSet::new();
    let mut twins: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut retfwd: BTreeMap<Key, Key> = BTreeMap::new();
    let mut forward: BTreeMap<Key, Key> = BTreeMap::new();
    let mut pe_targets: BTreeMap<Key, Key> = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<Key>> = BTreeMap::new();
    for key in index.keys() {
        by_name.entry(key.1.clone()).or_default().push(key.clone());
    }
    for keys in by_name.values() {
        for a in keys {
            for b in keys {
                if a != b {
                    edges.insert((a.clone(), b.clone(), "twin".to_string()));
                    twins.entry(a.clone()).or_default().insert(b.clone());
                }
            }
        }
    }
    let mut by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for key in index.keys() {
        by_module.entry(key.0.clone()).or_default().insert(key.1.clone());
    }
    for (mod_name, names) in &by_module {
        for name in names {
            if name.ends_with('A') || name.ends_with('W') {
                let other = format!(
                    "{}{}",
                    &name[..name.len() - 1],
                    if name.ends_with('A') { "W" } else { "A" }
                );
                if names.contains(&other) {
                    let a = (mod_name.clone(), name.clone());
                    let b = (mod_name.clone(), other);
                    edges.insert((a.clone(), b.clone(), "twin".to_string()));
                    edges.insert((b.clone(), a.clone(), "twin".to_string()));
                    twins.entry(a.clone()).or_default().insert(b.clone());
                    twins.entry(b).or_default().insert(a);
                }
            }
        }
    }
    let mut n_bd = 0i64;
    for m in &data.bindiff_matches {
        if fs(m, "stage") != Some("A") {
            continue;
        }
        if fi(m, "n_insns_a").unwrap_or(0).min(fi(m, "n_insns_b").unwrap_or(0))
            < MIN_BINDIFF_INSNS
        {
            continue;
        }
        let parse_key = |s: Option<&str>| -> Option<Key> {
            let (a, b) = s?.split_once('!')?;
            Some((a.to_lowercase(), b.to_string()))
        };
        let ka = parse_key(fs(m, "a"));
        let kb = parse_key(fs(m, "b"));
        let (ka, kb) = match (ka, kb) {
            (Some(a), Some(b)) => (a, b),
            _ => continue,
        };
        if !index.contains_key(&ka) || !index.contains_key(&kb) || ka == kb {
            continue;
        }
        edges.insert((ka.clone(), kb.clone(), "bindiff".to_string()));
        edges.insert((kb.clone(), ka.clone(), "bindiff".to_string()));
        twins.entry(ka.clone()).or_default().insert(kb.clone());
        twins.entry(kb).or_default().insert(ka);
        n_bd += 1;
    }
    for (key, record) in index {
        for (target_str, pure) in ret_written_calls(record) {
            if !pure {
                continue;
            }
            if let Some(target) = resolve_target(Some(&target_str), ordinal_map) {
                if index.contains_key(&target) {
                    retfwd.insert(key.clone(), target.clone());
                    edges.insert((target, key.clone(), "retfwd".to_string()));
                }
            }
        }
        if let Some(pe_str) = pe_forwarder_target(record) {
            if let Some(target) = resolve_forwarder_target(&pe_str, ordinal_map) {
                if index.contains_key(&target) {
                    pe_targets.insert(key.clone(), target.clone());
                    forward.insert(key.clone(), target.clone());
                    edges.insert((target, key.clone(), "forward".to_string()));
                }
            }
        }
        for e in evidence_of(record) {
            if let Some(dest) = e.strip_prefix("prop:thunk-of:") {
                if let Some((mod_name, name)) = dest.split_once('!') {
                    let target = (mod_name.to_lowercase(), name.to_string());
                    if index.contains_key(&target) && target != *key {
                        forward.insert(key.clone(), target.clone());
                        edges.insert((target, key.clone(), "forward".to_string()));
                    }
                }
            }
        }
        if let Some(target) = retfwd.get(key).cloned() {
            if wrapper_disqualifies_tools(record) && !forward.contains_key(key) {
                forward.insert(key.clone(), target.clone());
                edges.insert((target, key.clone(), "forward".to_string()));
            }
        }
    }
    let callers_set = import_callers(index, ordinal_map, &data.import_sites);
    let mut polymorphic = detect_polymorphic(index, &data.round8_targets);
    for (key, target) in &data.v5_targets {
        let (mod_name, name) = match key.split_once('!') {
            Some(v) => v,
            None => continue,
        };
        let k = (mod_name.to_lowercase(), name.to_string());
        if !index.contains_key(&k) {
            continue;
        }
        if let Some(per_arg) = target.get("per_arg") {
            for (_slot, d) in per_arg.fields() {
                if fi(d, "strong_pointer_votes").unwrap_or(0) > 0
                    && fi(d, "strong_scalar_votes").unwrap_or(0) > 0
                {
                    polymorphic.insert(k.clone());
                }
            }
        }
    }
    Graph {
        edges: edges.into_iter().collect(),
        twins: twins
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        retfwd,
        forward,
        pe_targets,
        callers: callers_set
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        polymorphic,
        n_bindiff_edges: n_bd,
    }
}

pub fn tarjan_sccs(
    nodes: &[Key],
    edges: &[(Key, Key, String)],
) -> Vec<Vec<Key>> {
    let mut succ: BTreeMap<Key, Vec<Key>> = BTreeMap::new();
    for (src, dst, _kind) in edges {
        succ.entry(src.clone()).or_default().push(dst.clone());
    }
    for v in succ.values_mut() {
        v.sort();
        v.dedup();
    }
    let mut index_of: HashMap<Key, usize> = HashMap::new();
    let mut lowlink: HashMap<Key, usize> = HashMap::new();
    let mut on_stack: HashSet<Key> = HashSet::new();
    let mut stack: Vec<Key> = Vec::new();
    let mut sccs: Vec<Vec<Key>> = Vec::new();
    let mut counter = 0usize;
    let mut roots: Vec<Key> = nodes.to_vec();
    roots.sort();
    for root in roots {
        if index_of.contains_key(&root) {
            continue;
        }
        // work: (node, next successor index)
        let mut work: Vec<(Key, usize)> = vec![(root.clone(), 0)];
        index_of.insert(root.clone(), counter);
        lowlink.insert(root.clone(), counter);
        counter += 1;
        stack.push(root.clone());
        on_stack.insert(root);
        while let Some((node, next_i)) = work.last().cloned() {
            let succs = succ.get(&node).cloned().unwrap_or_default();
            let mut advanced = false;
            let mut i = next_i;
            while i < succs.len() {
                let nxt = succs[i].clone();
                i += 1;
                if !index_of.contains_key(&nxt) {
                    if let Some(top) = work.last_mut() {
                        top.1 = i;
                    }
                    index_of.insert(nxt.clone(), counter);
                    lowlink.insert(nxt.clone(), counter);
                    counter += 1;
                    stack.push(nxt.clone());
                    on_stack.insert(nxt.clone());
                    work.push((nxt, 0));
                    advanced = true;
                    break;
                } else if on_stack.contains(&nxt) {
                    let v = index_of[&nxt];
                    let cur = lowlink[&node];
                    lowlink.insert(node.clone(), cur.min(v));
                }
            }
            if advanced {
                continue;
            }
            work.pop();
            if let Some((parent, _)) = work.last() {
                let parent = parent.clone();
                let v = lowlink[&node];
                let cur = lowlink[&parent];
                lowlink.insert(parent, cur.min(v));
            }
            if lowlink[&node] == index_of[&node] {
                let mut scc = Vec::new();
                loop {
                    let w = stack.pop().unwrap();
                    on_stack.remove(&w);
                    let done = w == node;
                    scc.push(w);
                    if done {
                        break;
                    }
                }
                scc.sort();
                sccs.push(scc);
            }
        }
    }
    let mut comp: HashMap<Key, usize> = HashMap::new();
    for (i, scc) in sccs.iter().enumerate() {
        for k in scc {
            comp.insert(k.clone(), i);
        }
    }
    let mut dag: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut indeg: BTreeMap<usize, i64> = BTreeMap::new();
    for (src, dst, _kind) in edges {
        let (cs, cd) = (comp[src], comp[dst]);
        if cs != cd && !dag.get(&cs).map(|s| s.contains(&cd)).unwrap_or(false) {
            dag.entry(cs).or_default().insert(cd);
            *indeg.entry(cd).or_insert(0) += 1;
        }
    }
    let mut ready: Vec<usize> = (0..sccs.len())
        .filter(|i| indeg.get(i).copied().unwrap_or(0) == 0)
        .collect();
    ready.sort();
    let mut order = Vec::new();
    while !ready.is_empty() {
        let c = ready.remove(0);
        order.push(c);
        if let Some(ds) = dag.get(&c).cloned() {
            for d in ds {
                let v = indeg.entry(d).or_insert(0);
                *v -= 1;
                if *v == 0 {
                    ready.push(d);
                }
            }
        }
        ready.sort();
    }
    if order.len() != sccs.len() {
        order = (0..sccs.len()).collect();
    }
    order.into_iter().map(|i| sccs[i].clone()).collect()
}

#[derive(Clone, PartialEq)]
pub struct NodeState {
    pub key: Key,
    pub tier: String,
    pub frozen: bool,
    pub lo: i64,
    pub hi: Option<i64>,
    pub pinned: Option<i64>,
    pub slot_kind: BTreeMap<i64, String>,
    pub slot_deref: BTreeMap<i64, bool>,
    pub slot_type: BTreeMap<i64, String>,
    pub slot_poison: BTreeSet<i64>,
    pub ret_kind: String,
    pub ret_type: Option<String>,
    pub void_anchored: bool,
    pub conflict: Option<String>,
    pub sources: BTreeSet<(String, Option<Key>, bool)>,
    pub widened: bool,
    pub arg_ptr_hint: bool,
    pub own_measured: bool,
    pub own_conflict: bool,
}

impl NodeState {
    fn snapshot(&self) -> NodeState {
        self.clone()
    }
    fn changed(&self, snap: &NodeState) -> bool {
        // Python snapshot: (lo, hi, pinned, slot_kind, slot_deref,
        // slot_type, ret_kind, ret_type, conflict, sources,
        // widened, slot_poison, void_anchored)
        self.lo != snap.lo
            || self.hi != snap.hi
            || self.pinned != snap.pinned
            || self.slot_kind != snap.slot_kind
            || self.slot_deref != snap.slot_deref
            || self.slot_type != snap.slot_type
            || self.ret_kind != snap.ret_kind
            || self.ret_type != snap.ret_type
            || self.conflict != snap.conflict
            || self.sources != snap.sources
            || self.widened != snap.widened
            || self.slot_poison != snap.slot_poison
            || self.void_anchored != snap.void_anchored
    }
}

fn init_states(
    index: &BTreeMap<Key, Json>,
    graph: &Graph,
    data: &JointData,
    round8_index: &HashMap<Key, Vec<i64>>,
) -> (BTreeMap<Key, NodeState>, BTreeMap<String, i64>) {
    let polymorphic = &graph.polymorphic;
    let mut states: BTreeMap<Key, NodeState> = BTreeMap::new();
    let mut stats: BTreeMap<String, i64> = BTreeMap::new();
    for (key, record) in index {
        let tier = fs(record, "sig_confidence").unwrap_or("").to_string();
        let frozen = tier == "medium" || tier == "high";
        let shape = filed_shape(record);
        let filed_argc = shape
            .as_ref()
            .map(|s| crate::infer::dword_count(&s.1))
            .unwrap_or(0);
        let filed_ret = shape.as_ref().map(|s| s.0.clone());
        if frozen {
            let mut ret_kind = ret_kind_of_type(filed_ret.as_deref()).to_string();
            if matches!(filed_ret.as_deref().map(|s| s.trim()), Some("DWORD") | Some("void *"))
                && !has_return_evidence(record)
            {
                ret_kind = "unknown".to_string();
            }
            let mut st = NodeState {
                key: key.clone(),
                tier: tier.clone(),
                frozen: true,
                lo: filed_argc,
                hi: Some(filed_argc),
                pinned: Some(filed_argc),
                slot_kind: BTreeMap::new(),
                slot_deref: BTreeMap::new(),
                slot_type: BTreeMap::new(),
                slot_poison: BTreeSet::new(),
                ret_kind,
                ret_type: None,
                void_anchored: false,
                conflict: None,
                sources: BTreeSet::new(),
                widened: false,
                arg_ptr_hint: false,
                own_measured: true,
                own_conflict: false,
            };
            if let Some(shape) = &shape {
                let (measured, _, _, _) = l1_slot_kinds(record);
                let mut measured_pos: BTreeSet<i64> =
                    measured.keys().copied().collect();
                for (pos, (s_ptr, s_scal, lean_ptr)) in
                    v5_slot_votes(&data.v5_targets, key)
                {
                    if s_ptr || s_scal || lean_ptr {
                        measured_pos.insert(pos);
                    }
                }
                for (pos, t) in shape.1.iter().enumerate() {
                    let pos = pos as i64;
                    if t == "..." {
                        continue;
                    }
                    let k = kind_of_type(Some(t));
                    if k == "unknown" {
                        continue;
                    }
                    if k != "ptr" && !measured_pos.contains(&pos) {
                        continue;
                    }
                    st.slot_kind.insert(pos, k.to_string());
                    if fs(record, "sig_source") != Some("unknown") {
                        st.slot_type.insert(pos, t.clone());
                    }
                }
                st.ret_type = filed_ret.clone();
            }
            st.sources.insert(("filed".to_string(), None, true));
            states.insert(key.clone(), st);
            continue;
        }
        let is_wrapper = wrapper_disqualifies_tools(record);
        let (mut own_val, own_conflict) = own_argc(record);
        if is_wrapper {
            own_val = None;
        }
        let (slots, arg_ptr_hint, ret_kind, _ret_strong) = l1_slot_kinds(record);
        let mut slot_kind: BTreeMap<i64, String> = BTreeMap::new();
        let mut slot_deref: BTreeMap<i64, bool> = BTreeMap::new();
        for (pos, (kind, _strong, deref)) in &slots {
            if kind == "conflict" {
                slot_kind.insert(
                    *pos,
                    if *deref { "ptr" } else { "unknown" }.to_string(),
                );
            } else {
                slot_kind.insert(*pos, kind.clone());
            }
            slot_deref.insert(*pos, *deref);
        }
        for (pos, (s_ptr, s_scal, lean_ptr)) in v5_slot_votes(&data.v5_targets, key) {
            if s_ptr {
                slot_kind.insert(pos, "ptr".to_string());
                slot_deref.insert(pos, true);
            } else if s_scal && slot_kind.get(&pos).map(|s| s.as_str()) != Some("ptr") {
                slot_kind.insert(pos, "numeric".to_string());
            } else if lean_ptr && !slot_kind.contains_key(&pos) {
                slot_kind.insert(pos, "ptr".to_string());
            }
        }
        let lo = own_val.unwrap_or(0);
        let mut hi: Option<i64> = None;
        let mut st_sources: BTreeSet<(String, Option<Key>, bool)> = BTreeSet::new();
        if !polymorphic.contains(key) {
            let values: Vec<i64> =
                round8_index.get(key).cloned().unwrap_or_default();
            let mut counts = Counter::new();
            for v in &values {
                counts.add(*v);
            }
            let mut recurring: Vec<i64> = counts
                .items
                .iter()
                .filter(|(_, c)| *c >= 2)
                .map(|(v, _)| *v)
                .collect();
            recurring.sort();
            if values.len() == 1 && values[0] >= lo {
                recurring = vec![values[0]];
            }
            let mut caller_source = false;
            if !recurring.is_empty() {
                *stats.entry("low_none_with_recurring_caller".into()).or_insert(0) += 1;
                let above: Vec<i64> =
                    recurring.iter().copied().filter(|v| *v >= lo).collect();
                if !above.is_empty() {
                    hi = Some(above[0]);
                    caller_source = true;
                }
            } else if values.len() == 1
                && own_val.is_some()
                && values[0] == own_val.unwrap()
            {
                st_sources.insert(("caller-1site".to_string(), None, false));
            }
            if caller_source {
                st_sources = BTreeSet::from([("caller".to_string(), None, false)]);
            }
        } else {
            *stats
                .entry("low_none_polymorphic_isolated".into())
                .or_insert(0) += 1;
        }
        let mut st = NodeState {
            key: key.clone(),
            tier: tier.clone(),
            frozen: false,
            lo,
            hi,
            pinned: None,
            slot_kind,
            slot_deref,
            slot_type: BTreeMap::new(),
            slot_poison: BTreeSet::new(),
            ret_kind,
            ret_type: None,
            void_anchored: false,
            conflict: None,
            sources: BTreeSet::new(),
            widened: false,
            arg_ptr_hint,
            own_measured: own_val.is_some(),
            own_conflict,
        };
        if own_val.is_some() {
            st.sources.insert(("own".to_string(), None, false));
        }
        st.sources.extend(st_sources);
        if evidence_of(record).iter().any(|e| {
            e.strip_prefix("ir:context-retuse-nullcmp")
                .map(|rest| {
                    rest.is_empty()
                        || (rest.starts_with(':')
                            && rest.len() > 1
                            && rest[1..].chars().all(|c| c.is_ascii_digit()))
                })
                .unwrap_or(false)
        }) {
            st.sources
                .insert(("caller-retuse".to_string(), None, false));
        }
        states.insert(key.clone(), st);
    }
    stats.insert("n_polymorphic".into(), polymorphic.len() as i64);
    (states, stats)
}

fn join_ret_kind(st: &mut NodeState, kind: &str, kind_anchored: bool) -> Option<String> {
    if kind == "unknown" || st.ret_kind == kind {
        return None;
    }
    if st.ret_kind == "unknown" {
        st.ret_kind = kind.to_string();
        return None;
    }
    if kind == "void" && !kind_anchored {
        return None;
    }
    if st.ret_kind == "void" && !st.void_anchored && kind != "void" && kind_anchored {
        st.ret_kind = kind.to_string();
        return None;
    }
    if st.ret_kind == "void" || kind == "void" {
        return Some("ret-kind void-vs-nonvoid".to_string());
    }
    if (st.ret_kind == "ptr" && kind == "int")
        || (st.ret_kind == "int" && kind == "ptr")
    {
        return Some("ret-kind ptr-vs-int".to_string());
    }
    None
}

fn join_slot_kind(
    st: &mut NodeState,
    pos: i64,
    kind: &str,
    strong: bool,
    deref: bool,
) -> Option<String> {
    if kind == "unknown" {
        return None;
    }
    let cur = st.slot_kind.get(&pos).cloned();
    match cur.as_deref() {
        None | Some("unknown") => {
            st.slot_kind.insert(pos, kind.to_string());
            st.slot_deref.insert(pos, deref);
            return None;
        }
        Some(c) if c == kind => {
            let prev = st.slot_deref.get(&pos).copied().unwrap_or(false);
            st.slot_deref.insert(pos, prev || deref);
            return None;
        }
        _ => {}
    }
    let cur = cur.unwrap();
    if cur == "nullable-ptr" && kind == "ptr" {
        st.slot_kind.insert(pos, "ptr".to_string());
        return None;
    }
    if cur == "ptr" && kind == "nullable-ptr" {
        return None;
    }
    let ptr_family = |k: &str| k == "ptr" || k == "nullable-ptr";
    if (ptr_family(&cur) || ptr_family(kind)) && (cur == "numeric" || kind == "numeric") {
        let ptr_is_deref = deref || st.slot_deref.get(&pos).copied().unwrap_or(false);
        if ptr_is_deref {
            st.slot_kind.insert(pos, "ptr".to_string());
            st.slot_deref.insert(pos, true);
            return None;
        }
        let cur_strong = true;
        if strong && !cur_strong {
            st.slot_kind.insert(pos, kind.to_string());
            return None;
        }
        if cur_strong && !strong {
            return None;
        }
        return Some(format!("slot-kind ptr-vs-numeric at arg{pos}"));
    }
    None
}

fn adopt_slot_type(
    st: &mut NodeState,
    pos: i64,
    nominal_in: &str,
    aw_target_is_a: bool,
    is_aw: bool,
) -> Option<String> {
    let nominal = if is_aw {
        aw_mapped_type(nominal_in, aw_target_is_a)
    } else {
        nominal_in.to_string()
    };
    if st.slot_poison.contains(&pos) {
        return Some(format!("slot-type-disagree at arg{pos}"));
    }
    let kind = kind_of_type(Some(&nominal));
    let cur_kind = st.slot_kind.get(&pos).cloned();
    if let Some(cur_kind) = &cur_kind {
        if cur_kind != "unknown" && kind != "unknown" && cur_kind != kind {
            if !((cur_kind == "ptr" || cur_kind == "nullable-ptr") && kind == "ptr") {
                return Some(format!("slot-type-disagree-kind at arg{pos}"));
            }
        }
    }
    if let Some(prev) = st.slot_type.get(&pos).cloned() {
        if prev != nominal {
            if kind_of_type(Some(&prev)) == "ptr"
                && kind_of_type(Some(&nominal)) == "ptr"
            {
                let prev_generic = is_generic_ptr(Some(&prev));
                let nom_generic = is_generic_ptr(Some(&nominal));
                if nom_generic && !prev_generic {
                    return Some(format!(
                        "slot-type-generic-ignored at arg{pos}"
                    ));
                }
                if prev_generic && !nom_generic {
                    st.slot_type.insert(pos, nominal);
                    return None;
                }
            }
            st.slot_type.remove(&pos);
            st.slot_poison.insert(pos);
            return Some(format!("slot-type-disagree at arg{pos}"));
        }
    }
    st.slot_type.insert(pos, nominal);
    None
}

struct SolverCtx<'a> {
    index: &'a BTreeMap<Key, Json>,
    poly_skip: &'a BTreeSet<Key>,
    mode_pin_lifts: Vec<(Key, Key, i64)>,
}

fn apply_twin_edge(
    ctx: &mut SolverCtx,
    dst: &mut NodeState,
    src: &NodeState,
    aw_pair: bool,
    bindiff: bool,
) -> Option<String> {
    if dst.frozen || dst.conflict.is_some() || src.conflict.is_some() {
        return None;
    }
    if ctx.poly_skip.contains(&src.key) && !src.frozen {
        return Some("skipped:polymorphic-source".to_string());
    }
    let anchored = src.frozen;
    let mut arity_refused = false;
    let mut lifted = false;
    if let Some(t) = src.pinned {
        if dst.own_measured && t < dst.lo {
            return Some(format!("twin-arity {t} < own floor {}", dst.lo));
        }
        if dst.own_measured && t > dst.lo {
            if mode_correct_pin(ctx.index, &src.key, t)
                || mode_correct_pin(ctx.index, &dst.key, t)
            {
                lifted = true;
            } else {
                arity_refused = true;
            }
        }
        if !arity_refused {
            let new_lo = dst.lo.max(t);
            let new_hi = dst.hi.map(|h| h.min(t)).unwrap_or(t);
            if new_hi < new_lo {
                return Some(format!("twin-arity {t} outside caller bound"));
            }
            dst.lo = new_lo;
            dst.hi = Some(new_hi);
            dst.pinned = Some(t);
            if lifted {
                ctx.mode_pin_lifts.push((dst.key.clone(), src.key.clone(), t));
            }
        }
    } else {
        let new_lo = dst.lo.max(src.lo);
        let mut new_hi = dst.hi;
        if let Some(sh) = src.hi {
            new_hi = Some(new_hi.map(|h| h.min(sh)).unwrap_or(sh));
        }
        if new_hi.map(|h| h < new_lo).unwrap_or(false) {
            return Some("twin-arity-range empty".to_string());
        }
        dst.lo = new_lo;
        dst.hi = new_hi;
        if new_hi.is_some() && new_lo == new_hi.unwrap() {
            dst.pinned = Some(new_lo);
        }
    }
    if !arity_refused {
        if !anchored && src.sources.iter().any(|(m, _, _)| m == "caller") {
            dst.sources
                .insert(("twin-caller".to_string(), Some(src.key.clone()), false));
        } else {
            dst.sources
                .insert(("twin".to_string(), Some(src.key.clone()), anchored));
        }
    }
    if !arity_refused
        && dst.pinned.is_some()
        && src.pinned == dst.pinned
    {
        let target_is_a = dst.key.1.ends_with('A');
        let pinned = dst.pinned.unwrap();
        for (pos, kind) in &src.slot_kind {
            let pos = *pos;
            if pos >= pinned {
                continue;
            }
            if let Some(err) = join_slot_kind(
                dst,
                pos,
                kind,
                true,
                src.slot_deref.get(&pos).copied().unwrap_or(false),
            ) {
                return Some(err);
            }
            if anchored {
                if let Some(nominal) = src.slot_type.get(&pos) {
                    adopt_slot_type(dst, pos, nominal, target_is_a, aw_pair);
                }
            } else if !bindiff
                && (src.slot_deref.get(&pos).copied().unwrap_or(false)
                    || kind == "ptr"
                    || kind == "nullable-ptr")
            {
                let mut nominal = src.slot_type.get(&pos).cloned();
                if nominal.is_none() {
                    if let Some(src_shape) =
                        ctx.index.get(&src.key).and_then(|r| filed_shape(r))
                    {
                        if (pos as usize) < src_shape.1.len() {
                            let filed_nom = &src_shape.1[pos as usize];
                            if kind_of_type(Some(filed_nom)) == "ptr" {
                                nominal = Some(filed_nom.clone());
                            } else if (filed_nom == "DWORD" || filed_nom == "void *")
                                && ctx
                                    .index
                                    .get(&src.key)
                                    .map(|r| wrapper_disqualifies_tools(r))
                                    .unwrap_or(false)
                            {
                                nominal = Some("LPVOID".to_string());
                            }
                        }
                    }
                }
                if let Some(nominal) = nominal {
                    adopt_slot_type(dst, pos, &nominal, target_is_a, aw_pair);
                }
            }
        }
    }
    if anchored && src.ret_kind == "void" {
        dst.void_anchored = true;
    }
    if src.ret_kind != "unknown" {
        if let Some(err) = join_ret_kind(dst, &src.ret_kind, anchored) {
            return Some(err);
        }
    }
    if anchored {
        if let Some(src_ret) = &src.ret_type {
            if src_ret != "DWORD" && src_ret != "void *" {
                match &dst.ret_type {
                    None => dst.ret_type = Some(src_ret.clone()),
                    Some(cur) if cur != src_ret => dst.ret_type = None,
                    _ => {}
                }
            }
        }
    }
    if arity_refused {
        dst.sources
            .insert(("twin-ret".to_string(), Some(src.key.clone()), anchored));
        return Some("refused:twin-arity-above-own".to_string());
    }
    None
}

fn apply_forward_edge(
    ctx: &SolverCtx,
    dst: &mut NodeState,
    src: &NodeState,
) -> Option<String> {
    if dst.frozen || dst.conflict.is_some() || src.conflict.is_some() {
        return None;
    }
    if ctx.poly_skip.contains(&src.key) && !src.frozen {
        return Some("skipped:polymorphic-source".to_string());
    }
    let anchored = src.frozen;
    if let Some(t) = src.pinned {
        if dst.own_measured && t < dst.lo {
            return Some(format!("forward-arity {t} < own floor {}", dst.lo));
        }
        if dst.own_measured && t > dst.lo {
            return Some("refused:forward-arity-above-own".to_string());
        }
        let new_lo = dst.lo.max(t);
        let new_hi = dst.hi.map(|h| h.min(t)).unwrap_or(t);
        if new_hi < new_lo {
            return Some(format!("forward-arity {t} outside caller bound"));
        }
        dst.lo = new_lo;
        dst.hi = Some(new_hi);
        dst.pinned = Some(t);
    } else {
        let new_lo = dst.lo.max(src.lo);
        let mut new_hi = dst.hi;
        if let Some(sh) = src.hi {
            new_hi = Some(new_hi.map(|h| h.min(sh)).unwrap_or(sh));
        }
        if new_hi.map(|h| h < new_lo).unwrap_or(false) {
            return Some("forward-arity-range empty".to_string());
        }
        dst.lo = new_lo;
        dst.hi = new_hi;
        if new_hi.is_some() && new_lo == new_hi.unwrap() {
            dst.pinned = Some(new_lo);
        }
    }
    dst.sources
        .insert(("forward".to_string(), Some(src.key.clone()), anchored));
    if dst.pinned.is_some() && src.pinned == dst.pinned {
        let pinned = dst.pinned.unwrap();
        for (pos, kind) in &src.slot_kind {
            let pos = *pos;
            if pos >= pinned {
                continue;
            }
            if let Some(err) = join_slot_kind(
                dst,
                pos,
                kind,
                true,
                src.slot_deref.get(&pos).copied().unwrap_or(false),
            ) {
                return Some(err);
            }
            if anchored {
                if let Some(nominal) = src.slot_type.get(&pos) {
                    adopt_slot_type(dst, pos, nominal, false, false);
                }
            }
        }
    }
    if anchored && src.ret_kind == "void" {
        dst.void_anchored = true;
    }
    if src.ret_kind != "unknown" {
        if let Some(err) = join_ret_kind(dst, &src.ret_kind, anchored) {
            return Some(err);
        }
    }
    if anchored {
        if let Some(src_ret) = &src.ret_type {
            if src_ret != "DWORD" && src_ret != "void *" {
                match &dst.ret_type {
                    None => dst.ret_type = Some(src_ret.clone()),
                    Some(cur) if cur != src_ret => dst.ret_type = None,
                    _ => {}
                }
            }
        }
    }
    None
}

fn apply_retfwd_edge(
    ctx: &SolverCtx,
    dst: &mut NodeState,
    src: &NodeState,
) -> Option<String> {
    if dst.frozen || dst.conflict.is_some() || src.conflict.is_some() {
        return None;
    }
    if ctx.poly_skip.contains(&src.key) && !src.frozen {
        return Some("skipped:polymorphic-source".to_string());
    }
    let anchored = src.frozen;
    if anchored && src.ret_kind == "void" {
        dst.void_anchored = true;
    }
    if src.ret_kind != "unknown" {
        if let Some(err) = join_ret_kind(dst, &src.ret_kind, anchored) {
            return Some(err);
        }
    }
    if anchored {
        if let Some(src_ret) = &src.ret_type {
            if src_ret != "DWORD" && src_ret != "void *" {
                match &dst.ret_type {
                    None => dst.ret_type = Some(src_ret.clone()),
                    Some(cur) if cur != src_ret => dst.ret_type = None,
                    _ => {}
                }
            }
        }
    }
    dst.sources
        .insert(("retfwd".to_string(), Some(src.key.clone()), anchored));
    None
}

pub struct SolveStats {
    pub n_edges: i64,
    pub n_edges_by_kind: BTreeMap<String, i64>,
    pub n_polymorphic: i64,
    pub widened_sccs: i64,
    pub conflicts: i64,
    pub mode_pin_lifts: Vec<(Key, Key, i64)>,
    /// Per-iteration changed-node counts summed over SCCs
    /// (index 0 = first SCC iteration).  Convergence record
    /// only; does not affect the solve.
    pub scc_iteration_changes: Vec<i64>,
    /// Largest SCC iteration count actually run.
    pub scc_iterations_max: i64,
}

fn apply_edge(
    ctx: &mut SolverCtx,
    states: &mut BTreeMap<Key, NodeState>,
    src_key: &Key,
    dst_key: &Key,
    kind: &str,
    conflicts: &mut i64,
) {
    let src = states[src_key].clone();
    let dst = states.get_mut(dst_key).unwrap();
    if dst.frozen || dst.conflict.is_some() {
        return;
    }
    let err = match kind {
        "twin" | "bindiff" => {
            let aw = is_aw_pair(&dst_key.1, &src_key.1).is_some();
            apply_twin_edge(ctx, dst, &src, aw, kind == "bindiff")
        }
        "forward" => apply_forward_edge(ctx, dst, &src),
        _ => apply_retfwd_edge(ctx, dst, &src),
    };
    if let Some(err) = err {
        if err.starts_with("refused:") || err.starts_with("skipped:") {
            return;
        }
        if err.starts_with("slot-type-disagree") {
            return;
        }
        dst.conflict = Some(err);
        *conflicts += 1;
    }
}

pub fn joint_solve(
    index: &BTreeMap<Key, Json>,
    graph: &Graph,
    data: &JointData,
) -> (BTreeMap<Key, NodeState>, SolveStats) {
    let (mut states, init_stats) = init_states(index, graph, data, &data.round8_index);
    let forward_pairs: BTreeSet<(Key, Key)> = graph
        .edges
        .iter()
        .filter(|(_, _, k)| k == "forward")
        .map(|(s, d, _)| (s.clone(), d.clone()))
        .collect();
    let edges: Vec<(Key, Key, String)> = graph
        .edges
        .iter()
        .filter(|(s, d, k)| !(k == "retfwd" && forward_pairs.contains(&(s.clone(), d.clone()))))
        .cloned()
        .collect();
    let mut n_edges_by_kind: BTreeMap<String, i64> = BTreeMap::new();
    for (_, _, k) in &edges {
        *n_edges_by_kind.entry(k.clone()).or_insert(0) += 1;
    }
    let mut incoming: BTreeMap<Key, Vec<(Key, String)>> = BTreeMap::new();
    for (src, dst, kind) in &edges {
        incoming
            .entry(dst.clone())
            .or_default()
            .push((src.clone(), kind.clone()));
    }
    for v in incoming.values_mut() {
        v.sort();
    }
    let nodes: Vec<Key> = index.keys().cloned().collect();
    let sccs = tarjan_sccs(&nodes, &edges);
    let mut ctx = SolverCtx {
        index,
        poly_skip: &graph.polymorphic,
        mode_pin_lifts: Vec::new(),
    };
    let mut widened_sccs = 0i64;
    let mut conflicts = 0i64;
    let mut scc_iteration_changes: Vec<i64> = Vec::new();
    let mut scc_iterations_max = 0i64;
    for scc in &sccs {
        let in_scc: BTreeSet<Key> = scc.iter().cloned().collect();
        for key in scc {
            if states[key].frozen {
                continue;
            }
            for (src_key, kind) in incoming.get(key).cloned().unwrap_or_default() {
                if in_scc.contains(&src_key) {
                    continue;
                }
                apply_edge(&mut ctx, &mut states, &src_key, key, &kind, &mut conflicts);
            }
        }
        let snapshot: BTreeMap<Key, NodeState> = scc
            .iter()
            .map(|k| (k.clone(), states[k].snapshot()))
            .collect();
        let mut converged = false;
        for it in 1..=MAX_ITERATIONS {
            scc_iterations_max = scc_iterations_max.max(it as i64);
            while scc_iteration_changes.len() < it {
                scc_iteration_changes.push(0);
            }
            let mut changed_any = false;
            for key in scc {
                if states[key].frozen || states[key].conflict.is_some() {
                    continue;
                }
                for (src_key, kind) in incoming.get(key).cloned().unwrap_or_default() {
                    if !in_scc.contains(&src_key) {
                        continue;
                    }
                    let before = states[key].snapshot();
                    apply_edge(
                        &mut ctx,
                        &mut states,
                        &src_key,
                        key,
                        &kind,
                        &mut conflicts,
                    );
                    if states[key].changed(&before) {
                        changed_any = true;
                        scc_iteration_changes[it - 1] += 1;
                    }
                }
            }
            if !changed_any {
                converged = true;
                break;
            }
        }
        if !converged {
            for k in scc {
                let snap = snapshot[k].clone();
                let st = states.get_mut(k).unwrap();
                *st = snap;
                st.widened = true;
            }
            widened_sccs += 1;
        }
    }
    let conflicts_total = states.values().filter(|st| st.conflict.is_some()).count() as i64;
    (
        states,
        SolveStats {
            n_edges: edges.len() as i64,
            n_edges_by_kind,
            n_polymorphic: init_stats.get("n_polymorphic").copied().unwrap_or(0),
            widened_sccs,
            conflicts: conflicts_total,
            mode_pin_lifts: ctx.mode_pin_lifts,
            scc_iteration_changes,
            scc_iterations_max,
        },
    )
}

fn sites_agree_on_slot(hint_frac: &BTreeMap<i64, f64>, pos: i64) -> bool {
    if hint_frac.is_empty() {
        return true;
    }
    match hint_frac.get(&pos) {
        None => true,
        Some(frac) => *frac >= 0.9,
    }
}

fn rebuild_prototype(
    record: &Json,
    state: &NodeState,
    arity: i64,
    hint_frac: &BTreeMap<i64, f64>,
) -> (Option<String>, Vec<Json>, Vec<String>) {
    let shape = match filed_shape(record) {
        Some(s) => s,
        None => return (None, Vec::new(), vec!["unparseable-prototype".to_string()]),
    };
    let (filed_ret, filed_types, _filed_names, name, _varargs) = shape;
    let mut new_types: Vec<String> = Vec::new();
    let mut slot_changes: Vec<Json> = Vec::new();
    for pos in 0..arity {
        if (pos as usize) < filed_types.len() {
            let filed_t = &filed_types[pos as usize];
            let new_t = state.slot_type.get(&pos);
            let mut replace = false;
            if let Some(new_t) = new_t {
                if new_t != filed_t
                    && (filed_t == "DWORD"
                        || filed_t == "void *"
                        || filed_t == "LPVOID"
                        || filed_t == "LPCVOID")
                    && sites_agree_on_slot(hint_frac, pos)
                {
                    let joint_kind = state.slot_kind.get(&pos).map(|s| s.as_str());
                    let new_kind = kind_of_type(Some(new_t));
                    if matches!(joint_kind, None | Some("unknown"))
                        || new_kind == "unknown"
                        || Some(new_kind) == joint_kind
                        || (matches!(joint_kind, Some("ptr") | Some("nullable-ptr"))
                            && new_kind == "ptr")
                    {
                        replace = true;
                    }
                }
            }
            if replace {
                new_types.push(new_t.unwrap().clone());
                slot_changes.push(obj(vec![
                    ("pos", Json::int(pos)),
                    ("old", Json::str(filed_t)),
                    ("new", Json::str(new_t.unwrap())),
                ]));
            } else {
                new_types.push(filed_t.clone());
            }
        } else {
            let new_t = state
                .slot_type
                .get(&pos)
                .cloned()
                .unwrap_or_else(|| "DWORD".to_string());
            slot_changes.push(obj(vec![
                ("pos", Json::int(pos)),
                ("old", Json::Null),
                ("new", Json::str(&new_t)),
            ]));
            new_types.push(new_t);
        }
    }
    let mut new_ret = filed_ret.clone();
    let filed_placeholder = filed_ret == "DWORD" || filed_ret == "void *";
    if let Some(ret_type) = &state.ret_type {
        if filed_placeholder
            && (ret_kind_of_type(Some(ret_type)) == state.ret_kind
                || state.ret_kind == "unknown")
        {
            new_ret = ret_type.clone();
        }
    } else if state.ret_kind == "void" && state.void_anchored && filed_placeholder {
        new_ret = "void".to_string();
    }
    let params = if new_types.is_empty() {
        "void".to_string()
    } else {
        new_types
            .iter()
            .enumerate()
            .map(|(i, t)| format!("{t} a{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    (
        Some(format!("{new_ret} {name}({params});")),
        slot_changes,
        Vec::new(),
    )
}

pub fn decide(
    key: &Key,
    record: &Json,
    state: &NodeState,
    _index: &BTreeMap<Key, Json>,
    _graph: &Graph,
    data: &JointData,
) -> (Option<Json>, Option<Json>, Option<String>) {
    let tier = fs(record, "sig_confidence").unwrap_or("");
    if tier != "low" && tier != "none" {
        return (None, None, None);
    }
    if let Some(conflict) = &state.conflict {
        return (None, None, Some(format!("joint-conflict: {conflict}")));
    }
    if state.own_conflict {
        return (None, None, Some("own-prologue-conflict".to_string()));
    }
    if has_dispute(record) {
        return (None, None, Some("disputed-evidence".to_string()));
    }
    let shape = match filed_shape(record) {
        Some(s) => s,
        None => return (None, None, Some("unparseable-prototype".to_string())),
    };
    if shape.4 {
        return (None, None, Some("varargs".to_string()));
    }
    let arity = if let Some(pinned) = state.pinned {
        pinned
    } else if state.hi.is_some() && state.lo == state.hi.unwrap() {
        state.lo
    } else {
        return (
            None,
            None,
            Some(format!(
                "arity-range [{},{}]",
                state.lo,
                state.hi.map(|h| h.to_string()).unwrap_or_else(|| "inf".to_string())
            )),
        );
    };
    if arity > MAX_ARITY {
        return (None, None, Some("arity-above-cap".to_string()));
    }
    let mut filed_ret_kind = ret_kind_of_type(Some(&shape.0)).to_string();
    if shape.0.trim() == "DWORD" || shape.0.trim() == "void *" {
        if !has_return_evidence(record) {
            filed_ret_kind = "unknown".to_string();
        } else {
            let ev_kind = l1_slot_kinds(record).2;
            if ev_kind != "unknown" {
                filed_ret_kind = ev_kind;
            }
        }
    }
    if filed_ret_kind != "unknown" && state.ret_kind != "unknown" {
        if filed_ret_kind == "void" && state.ret_kind != "void" {
            return (None, None, Some("ret-kind void-vs-nonvoid".to_string()));
        }
        if (filed_ret_kind == "ptr" || filed_ret_kind == "int")
            && (state.ret_kind == "ptr" || state.ret_kind == "int")
            && filed_ret_kind != state.ret_kind
        {
            return (None, None, Some("ret-kind mismatch".to_string()));
        }
    }
    let mut sources: Vec<(String, Option<String>, bool)> = state
        .sources
        .iter()
        .map(|(mech, t, anch)| {
            (
                mech.clone(),
                t.as_ref().map(|(m, n)| format!("{m}!{n}")),
                *anch,
            )
        })
        .collect();
    sources.sort();
    let mechs: BTreeSet<String> = sources.iter().map(|(m, _, _)| m.clone()).collect();
    let has_anchored = sources.iter().any(|(_, _, a)| *a);
    if sources.len() < 2 {
        return (None, None, Some("single-source".to_string()));
    }
    if !has_anchored
        && !(mechs.contains("own") && mechs.contains("caller"))
        && !(mechs.contains("own") && mechs.contains("twin-caller"))
    {
        return (None, None, Some("no-anchored-source".to_string()));
    }
    if !["own", "caller", "caller-1site", "twin", "forward", "twin-caller"]
        .iter()
        .any(|m| mechs.contains(*m))
    {
        return (None, None, Some("return-only".to_string()));
    }
    let (_values, hint_frac, _n) = caller_setup(data, key);
    let (new_proto, slot_changes, _notes) =
        rebuild_prototype(record, state, arity, &hint_frac);
    let new_proto = match new_proto {
        Some(p) => p,
        None => return (None, None, Some("rebuild-failed".to_string())),
    };
    let mut tags: Vec<String> = Vec::new();
    if mechs.contains("twin") || mechs.contains("twin-caller") {
        tags.push(TAG_TWIN_ARITY.to_string());
        if slot_changes
            .iter()
            .any(|c| !matches!(f(c, "old"), None | Some(Json::Null)))
        {
            tags.push(TAG_TWIN_TYPE.to_string());
        }
    }
    if mechs.contains("caller") || mechs.contains("caller-1site") {
        tags.push(TAG_CALLER_ARITY.to_string());
        if mechs.contains("own") {
            tags.push(TAG_OWN_CALLER.to_string());
        }
    }
    if mechs.contains("retfwd") {
        tags.push(TAG_RET_FWD.to_string());
    }
    if mechs.contains("forward") {
        tags.push(TAG_FORWARD.to_string());
    }
    if mechs.contains("twin-ret") {
        tags.push(TAG_TWIN_RET.to_string());
    }
    tags.sort();
    tags.dedup();
    let mut new_record = record.clone();
    new_record.set("prototype", Json::str(&new_proto));
    new_record.set("sig_confidence", Json::str("medium"));
    if fs(&new_record, "sig_source") == Some("unknown") {
        new_record.set("sig_source", Json::str("inferred"));
    }
    let mut evidence = evidence_of(record);
    for tag in &tags {
        if !evidence.contains(tag) {
            evidence.push(tag.clone());
        }
    }
    set_evidence(&mut new_record, evidence);
    let entry = obj(vec![
        ("module", Json::str(&key.0)),
        ("name", Json::str(&key.1)),
        (
            "old_prototype",
            opt_str(&fs(record, "prototype").map(|s| s.to_string())),
        ),
        ("new_prototype", Json::str(&new_proto)),
        ("old_tier", Json::str(tier)),
        ("new_tier", Json::str("medium")),
        (
            "joint_evidence",
            Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
        ),
        (
            "constraint_sources",
            Json::Arr(
                sources
                    .iter()
                    .map(|(m, t, a)| {
                        obj(vec![
                            ("mechanism", Json::str(m)),
                            ("target", opt_str(t)),
                            ("anchored", Json::Bool(*a)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "arity",
            obj(vec![
                ("lo", Json::int(state.lo)),
                (
                    "hi",
                    state.hi.map(Json::int).unwrap_or(Json::Null),
                ),
                ("pinned", Json::int(arity)),
            ]),
        ),
        ("ret_kind", Json::str(&state.ret_kind)),
        ("slot_changes", Json::Arr(slot_changes)),
        ("widened", Json::Bool(state.widened)),
    ]);
    (Some(new_record), Some(entry), None)
}

// ---------------------------------------------------------------------------
// joint_fresh
// ---------------------------------------------------------------------------

const POINTER_HINTS: [&str; 7] = [
    "LPVOID", "LPWSTR", "LPSTR", "FARPROC", "LPDWORD", "LPWORD", "LPBYTE",
];

pub fn build_joint_data(
    analyses_in: &[Json],
    results: &Json,
    hint_mode: &str,
) -> (JointData, BTreeMap<String, i64>) {
    build_joint_data_inner(analyses_in, results, hint_mode, false)
}

fn build_joint_data_inner(
    analyses_in: &[Json],
    results: &Json,
    hint_mode: &str,
    prerenamed: bool,
) -> (JointData, BTreeMap<String, i64>) {
    // On already-renamed analyses the rename is a no-op (every
    // target key already exists), so prerenamed skips the full
    // analyses clone it used to make each round.
    let rename_map = if prerenamed {
        std::collections::BTreeMap::new()
    } else {
        forwarder_rename_map(analyses_in)
    };
    let mut stats: BTreeMap<String, i64> = BTreeMap::new();
    if prerenamed {
        stats.insert("n_renamed_exports".into(), 0);
    }
    let analyses_owned;
    let analyses: &[Json] = if !rename_map.is_empty() {
        let (renamed_analyses, renamed) =
            apply_forwarder_rename(analyses_in, &rename_map);
        stats.insert("n_renamed_exports".into(), renamed.len() as i64);
        analyses_owned = renamed_analyses;
        &analyses_owned
    } else {
        analyses_in
    };
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    let mut ordinal_map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_name.clone(), ord), e);
                ordinal_map
                    .entry(mod_name.clone())
                    .or_default()
                    .insert(ord.to_string(), fs(e, "key").unwrap_or("").to_string());
            }
        }
    }
    let mut sites_by_target: BTreeMap<Key, Vec<&Json>> = BTreeMap::new();
    let mut import_sites: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    let mut n_import_sites = 0i64;
    for a in analyses {
        let caller_mod = fs(a, "module").unwrap_or("").to_string();
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            let key = fs(cs, "target_key").unwrap_or("").to_string();
            if dll.is_empty() || key.is_empty() {
                continue;
            }
            let key = resolve_ordinal_key(&dll, &key, &by_dll_ord);
            let target = if let Some(rest) = key.strip_prefix("Ordinal_") {
                format!("{dll}!#{rest}")
            } else {
                format!("{dll}!{key}")
            };
            n_import_sites += 1;
            import_sites.insert((target, caller_mod.clone()));
            sites_by_target
                .entry((dll, key))
                .or_default()
                .push(cs);
        }
    }
    crate::infer_run::rss_trace(&format!(
        "joint-data:sites-built n_sites={} pairs={} targets={} refs={}",
        n_import_sites,
        import_sites.len(),
        sites_by_target.len(),
        sites_by_target.values().map(|v| v.len()).sum::<usize>()
    ));
    stats.insert("n_import_sites".into(), n_import_sites);
    stats.insert("n_targets_with_sites".into(), sites_by_target.len() as i64);
    let mut round8_targets: BTreeMap<String, Json> = BTreeMap::new();
    // round8_index is built directly (same key order and
    // per-key value order as the former round8_sites records,
    // which had no other consumer).
    let mut round8_index: HashMap<Key, Vec<i64>> = HashMap::new();
    let mut n_round8_sites = 0i64;
    for ((dll, key), sites) in &sites_by_target {
        let argcs: Vec<i64> = sites.iter().filter_map(|s| fi(s, "argc")).collect();
        if argcs.is_empty() {
            continue;
        }
        let mut hist = Counter::new();
        for v in &argcs {
            hist.add(*v);
        }
        let n = argcs.len() as i64;
        let (modal_argc, modal_n) = hist.most_common1();
        let mut hist_sorted = hist.items.clone();
        hist_sorted.sort();
        let hint_slot_frac = if hint_mode == "liveness" {
            let max_argc = *argcs.iter().max().unwrap();
            Json::Obj(
                (0..max_argc)
                    .map(|pos| {
                        let frac = argcs.iter().filter(|v| **v > pos).count() as f64
                            / n as f64;
                        (pos.to_string(), Json::Num(format!("{frac}")))
                    })
                    .collect(),
            )
        } else {
            Json::Obj(Vec::new())
        };
        round8_targets.insert(
            format!("{dll}!{key}"),
            obj(vec![
                (
                    "setup_argc_hist",
                    Json::Obj(
                        hist_sorted
                            .iter()
                            .map(|(v, c)| (v.to_string(), Json::int(*c)))
                            .collect(),
                    ),
                ),
                ("n_sites", Json::int(n)),
                ("modal_setup_argc", Json::int(modal_argc)),
                (
                    "modal_agree",
                    Json::Num(format!("{}", modal_n as f64 / n as f64)),
                ),
                ("hint_slot_frac", hint_slot_frac),
            ]),
        );
        n_round8_sites += argcs.len() as i64;
        round8_index
            .entry((dll.clone(), key.clone()))
            .or_default()
            .extend(argcs.iter().copied());
    }
    stats.insert("n_round8_targets".into(), round8_targets.len() as i64);
    stats.insert("n_round8_sites".into(), n_round8_sites);
    let mut v5_targets: BTreeMap<String, Json> = BTreeMap::new();
    for ((dll, key), sites) in &sites_by_target {
        let mut slots: BTreeSet<i64> = BTreeSet::new();
        for s in sites {
            for field in ["arg_types", "arg_strong", "arg_consts"] {
                if let Some(m) = s.get(field) {
                    for (k, _) in m.fields() {
                        if let Ok(pos) = k.parse::<i64>() {
                            slots.insert(pos);
                        }
                    }
                }
            }
        }
        let mut per_arg: Vec<(String, Json)> = Vec::new();
        for pos in slots {
            let (mut sp, mut ss, mut lp) = (0i64, 0i64, 0i64);
            for s in sites {
                let strong = s
                    .get("arg_strong")
                    .and_then(|m| m.get(&pos.to_string()));
                if strong.map(|v| v.truthy()).unwrap_or(false) {
                    sp += 1;
                    continue;
                }
                if let Some(types) =
                    s.get("arg_types").and_then(|m| m.get(&pos.to_string()))
                {
                    if types
                        .fields()
                        .iter()
                        .any(|(t, _)| POINTER_HINTS.contains(&t.as_str()))
                    {
                        lp += 1;
                    }
                }
                if let Some(consts) =
                    s.get("arg_consts").and_then(|m| m.get(&pos.to_string()))
                {
                    if consts.get("const:1").is_some() {
                        ss += 1;
                    }
                }
            }
            if sp != 0 || ss != 0 || lp != 0 {
                per_arg.push((
                    pos.to_string(),
                    obj(vec![
                        ("strong_pointer_votes", Json::int(sp)),
                        ("strong_scalar_votes", Json::int(ss)),
                        ("lean_pointer_votes", Json::int(lp)),
                    ]),
                ));
            }
        }
        if !per_arg.is_empty() {
            v5_targets.insert(
                format!("{dll}!{key}"),
                obj(vec![("per_arg", Json::Obj(per_arg))]),
            );
        }
    }
    crate::infer_run::rss_trace("joint-data:round8+v5-built");
    stats.insert("n_v5_targets".into(), v5_targets.len() as i64);
    let mut inference = results.clone();
    let mut thunk_tags: Vec<(String, String, String)> = Vec::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        if inference.get(&mod_name).map(|m| !m.truthy()).unwrap_or(true) {
            continue;
        }
        let tmap = a.get("thunk_map").cloned().unwrap_or(Json::Obj(Vec::new()));
        for e in farr(a, "exports") {
            let key = fs(e, "key").unwrap_or("").to_string();
            let oc = a
                .get("owncode")
                .and_then(|oc| oc.get(&key))
                .cloned()
                .unwrap_or(Json::Obj(Vec::new()));
            let mut target: Option<String> = None;
            if let Some(alias_key) = fs(&oc, "alias_target_key").filter(|s| !s.is_empty()) {
                target = Some(format!("{mod_name}!{alias_key}"));
            } else if fb(&oc, "is_thunk") {
                let rva = fi(e, "rva").unwrap_or(0) & !1;
                if let Some(hit) = tmap.get(&rva.to_string()).and_then(|h| h.as_arr()) {
                    if hit.len() >= 2 {
                        target = Some(format!(
                            "{}!{}",
                            hit[0].as_str().unwrap_or("").to_lowercase(),
                            hit[1].as_str().unwrap_or("")
                        ));
                    }
                }
            }
            let target = match target {
                Some(t) => t,
                None => continue,
            };
            let rec = crate::infer::entry_mut(&mut inference, &mod_name, &key);
            let rec = match rec {
                Some(r) => r,
                None => continue,
            };
            let tag = format!("prop:thunk-of:{target}");
            let mut ev = evidence_of(rec);
            if !ev.contains(&tag) {
                ev.push(tag.clone());
                set_evidence(rec, ev);
                *stats.entry("n_prop_thunk_tags".into()).or_insert(0) += 1;
            }
            thunk_tags.push((mod_name.clone(), key, tag));
        }
    }
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        if inference.get(&mod_name).map(|m| !m.truthy()).unwrap_or(true) {
            continue;
        }
        for e in farr(a, "exports") {
            let key = fs(e, "key").unwrap_or("").to_string();
            let oc = a
                .get("owncode")
                .and_then(|oc| oc.get(&key))
                .cloned()
                .unwrap_or(Json::Obj(Vec::new()));
            let fwd = ints(farr(&oc, "passthrough_forwarded"));
            if fwd.is_empty() {
                continue;
            }
            let rec = crate::infer::entry_mut(&mut inference, &mod_name, &key);
            let rec = match rec {
                Some(r) => r,
                None => continue,
            };
            let tag = format!(
                "owncode:passthrough-fwd-{}args",
                fwd.iter().max().unwrap() + 1
            );
            let mut ev = evidence_of(rec);
            if !ev.contains(&tag) {
                ev.push(tag);
                set_evidence(rec, ev);
                *stats.entry("n_passthrough_fwd_tags".into()).or_insert(0) += 1;
            }
        }
    }
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        if inference.get(&mod_name).map(|m| !m.truthy()).unwrap_or(true) {
            continue;
        }
        for e in farr(a, "exports") {
            let key = fs(e, "key").unwrap_or("").to_string();
            let oc = a
                .get("owncode")
                .and_then(|oc| oc.get(&key))
                .cloned()
                .unwrap_or(Json::Obj(Vec::new()));
            let positions = ints(farr(&oc, "arg_deref"));
            if positions.is_empty() {
                continue;
            }
            let rec = crate::infer::entry_mut(&mut inference, &mod_name, &key);
            let rec = match rec {
                Some(r) => r,
                None => continue,
            };
            let mut ev = evidence_of(rec);
            for pos in positions.into_iter().collect::<BTreeSet<_>>() {
                let tag = format!("owncode:arg-deref-{pos}");
                if !ev.contains(&tag) {
                    ev.push(tag);
                    *stats.entry("n_arg_deref_tags".into()).or_insert(0) += 1;
                }
            }
            set_evidence(rec, ev);
        }
    }
    crate::infer_run::rss_trace("joint-data:inference-tagged");
    let (bindiff_matches, n_bindiff_groups) =
        build_bindiff_matches(analyses, &inference, Some(&sites_by_target));
    stats.insert("n_bindiff_matches".into(), bindiff_matches.len() as i64);
    crate::infer_run::rss_trace("joint-data:bindiff-built");
    stats.insert("n_bindiff_groups".into(), n_bindiff_groups);
    (
        JointData {
            inference,
            ordinal_map,
            import_sites,
            round8_targets,
            v5_targets,
            bindiff_matches,
            thunk_tags,
            round8_index,
        },
        stats,
    )
}

pub fn build_bindiff_matches(
    analyses: &[Json],
    inference: &Json,
    sites_by_target: Option<&BTreeMap<Key, Vec<&Json>>>,
) -> (Vec<Json>, i64) {
    let mut by_hash: BTreeMap<String, Vec<(String, String, i64)>> = BTreeMap::new();
    // Python dict insertion order for by_hash groups: first-seen hash.
    let mut hash_order: Vec<String> = Vec::new();
    let mut own_floor: HashMap<Key, Option<i64>> = HashMap::new();
    let mut own_code: HashMap<Key, &Json> = HashMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            let key = fs(e, "key").unwrap_or("").to_string();
            let oc = a.get("owncode").and_then(|oc| oc.get(&key));
            own_floor.insert(
                (mod_name.clone(), key.clone()),
                oc.and_then(|oc| fi(oc, "argc")),
            );
            if let Some(oc) = oc {
                own_code.insert((mod_name.clone(), key.clone()), oc);
            }
            let h = oc.and_then(|oc| fs(oc, "body_hash")).filter(|s| !s.is_empty());
            let n = oc.and_then(|oc| fi(oc, "body_n_insns")).unwrap_or(0);
            if h.is_none() || n < MIN_BINDIFF_INSNS {
                continue;
            }
            let h = h.unwrap().to_string();
            if !by_hash.contains_key(&h) {
                hash_order.push(h.clone());
            }
            by_hash
                .entry(h)
                .or_default()
                .push((mod_name.clone(), key, n));
        }
    }
    let dispatch_codes_differ = |f: &(String, String, i64),
                                 t: &(String, String, i64)|
     -> bool {
        let fc = own_code
            .get(&(f.0.clone(), f.1.clone()))
            .and_then(|oc| oc.get("dispatch_code").cloned());
        let tc = own_code
            .get(&(t.0.clone(), t.1.clone()))
            .and_then(|oc| oc.get("dispatch_code").cloned());
        match (fc, tc) {
            (Some(fc), Some(tc)) if !matches!(fc, Json::Null) && !matches!(tc, Json::Null) => {
                let fv: Option<Vec<i64>> = fc
                    .as_arr()
                    .map(|a| a.iter().map(|x| x.as_i64()).collect::<Option<Vec<_>>>())
                    .flatten();
                let tv: Option<Vec<i64>> = tc
                    .as_arr()
                    .map(|a| a.iter().map(|x| x.as_i64()).collect::<Option<Vec<_>>>())
                    .flatten();
                match (fv, tv) {
                    (Some(fv), Some(tv)) => fv != tv,
                    _ => false,
                }
            }
            _ => false,
        }
    };
    let tier = |mod_name: &str, key: &str| -> Option<String> {
        crate::infer::entry(inference, mod_name, key)
            .and_then(|r| fs(r, "sig_confidence").map(|s| s.to_string()))
    };
    let filed_argc = |mod_name: &str, key: &str| -> Option<i64> {
        let rec = crate::infer::entry(inference, mod_name, key)?;
        let proto = fs(rec, "prototype").unwrap_or("").trim().trim_end_matches(';');
        if proto.contains("...") {
            return None;
        }
        parse_prototype(proto).2.map(|a| a as i64)
    };
    let n_sites = |mod_name: &str, key: &str| -> usize {
        if let Some(map) = sites_by_target {
            return map
                .get(&(mod_name.to_string(), key.to_string()))
                .map(|v| v.len())
                .unwrap_or(0);
        }
        let mut n = 0;
        for a in analyses {
            for cs in farr(a, "callsites") {
                if fs(cs, "target_dll").unwrap_or("").to_lowercase() == mod_name
                    && fs(cs, "target_key") == Some(key)
                {
                    n += 1;
                }
            }
        }
        n
    };
    let aw = |m2: &str, k2: &str, mod_name: &str, key: &str| -> bool {
        m2 == mod_name
            && k2.len() >= 2
            && key.len() >= 2
            && k2[..k2.len() - 1] == key[..key.len() - 1]
            && ((k2.ends_with('A') && key.ends_with('W'))
                || (k2.ends_with('W') && key.ends_with('A')))
    };
    // Precomputed equivalents of the Python per-pair full scans
    // (_has_frozen_twin / _has_return_authority): same-name modules
    // and A/W counterpart presence, by tier / return evidence.
    let mut frozen_name_modules: HashMap<String, Vec<String>> = HashMap::new();
    let mut frozen_aw: BTreeSet<(String, String)> = BTreeSet::new();
    let mut authority_name_modules: HashMap<String, Vec<String>> = HashMap::new();
    let mut authority_aw: BTreeSet<(String, String)> = BTreeSet::new();
    for (m2, mm) in inference.fields() {
        for (k2, rec) in mm.fields() {
            let counterpart = if k2.len() >= 2 && (k2.ends_with('A') || k2.ends_with('W')) {
                Some(format!(
                    "{}{}",
                    &k2[..k2.len() - 1],
                    if k2.ends_with('A') { "W" } else { "A" }
                ))
            } else {
                None
            };
            if matches!(fs(rec, "sig_confidence"), Some("medium") | Some("high")) {
                frozen_name_modules
                    .entry(k2.clone())
                    .or_default()
                    .push(m2.clone());
                if let Some(cp) = &counterpart {
                    frozen_aw.insert((m2.clone(), cp.clone()));
                }
            }
            if has_return_evidence(rec) {
                authority_name_modules
                    .entry(k2.clone())
                    .or_default()
                    .push(m2.clone());
                if let Some(cp) = &counterpart {
                    authority_aw.insert((m2.clone(), cp.clone()));
                }
            }
        }
    }
    let has_frozen_twin = |mod_name: &str, key: &str| -> bool {
        frozen_name_modules
            .get(key)
            .map(|mods| mods.iter().any(|m| m != mod_name))
            .unwrap_or(false)
            || frozen_aw.contains(&(mod_name.to_string(), key.to_string()))
    };
    let has_return_authority = |mod_name: &str, key: &str| -> bool {
        authority_name_modules
            .get(key)
            .map(|mods| mods.iter().any(|m| m != mod_name))
            .unwrap_or(false)
            || authority_aw.contains(&(mod_name.to_string(), key.to_string()))
    };
    let mut matches = Vec::new();
    let mut n_groups = 0i64;
    for h in &hash_order {
        let members = &by_hash[h];
        if members.len() < 2 {
            continue;
        }
        n_groups += 1;
        let frozen: Vec<_> = members
            .iter()
            .filter(|m| matches!(tier(&m.0, &m.1).as_deref(), Some("medium") | Some("high")))
            .collect();
        let targets: Vec<_> = members
            .iter()
            .filter(|m| matches!(tier(&m.0, &m.1).as_deref(), Some("low") | Some("none")))
            .collect();
        for f in &frozen {
            let src_argc = match filed_argc(&f.0, &f.1) {
                Some(v) => v,
                None => continue,
            };
            for t in &targets {
                if f.1 == t.1 || (f.0 == t.0 && aw(&f.0, &f.1, &t.0, &t.1)) {
                    continue;
                }
                if dispatch_codes_differ(f, t) {
                    continue;
                }
                let lo = own_floor.get(&(t.0.clone(), t.1.clone())).copied().flatten();
                if lo != Some(src_argc) {
                    continue;
                }
                if n_sites(&t.0, &t.1) != 0 {
                    continue;
                }
                if has_frozen_twin(&t.0, &t.1) {
                    continue;
                }
                if has_return_authority(&t.0, &t.1) {
                    continue;
                }
                matches.push(obj(vec![
                    ("a", Json::str(&format!("{}!{}", f.0, f.1))),
                    ("b", Json::str(&format!("{}!{}", t.0, t.1))),
                    ("stage", Json::str("A")),
                    ("n_insns_a", Json::int(f.2)),
                    ("n_insns_b", Json::int(t.2)),
                ]));
            }
        }
    }
    (matches, n_groups)
}

// ---------------------------------------------------------------------------
// joint_proto_r6c validation gate
// ---------------------------------------------------------------------------

const R6C_POINTER_LIKE: [&str; 15] = [
    "LPVOID", "LPCVOID", "LPWSTR", "LPSTR", "LPCTSTR", "LPCWSTR", "LPCSTR",
    "PVOID", "LPBYTE", "PBYTE", "void *", "LPVOID *", "FARPROC", "LPDWORD",
    "LPWORD",
];
pub const TAG_SLOT: &str = "joint:r6c:verified-twin-type";
pub const TAG_RET: &str = "joint:r6c:verified-twin-ret";

/// joint_proto_r6c.parse_prototype -> (ret, types, name)
pub fn r6c_parse_prototype(proto: Option<&str>) -> Option<(String, Vec<String>, String)> {
    let proto = proto.filter(|s| !s.is_empty())?;
    let s = proto.trim();
    // ^\s*([\w\s\*]+?)\s*([^\s(]+)\s*\((.*)\)\s*;\s*$
    if !s.ends_with(';') {
        return None;
    }
    let s = s[..s.len() - 1].trim_end();
    if !s.ends_with(')') {
        return None;
    }
    let paren = s.find('(')?;
    let prefix = s[..paren].trim_end();
    // name = trailing [^\s(]+ ; ret = [\w\s\*]+? before it
    let mut j = prefix.len();
    while j > 0 {
        let c = prefix.as_bytes()[j - 1];
        if c.is_ascii_whitespace() || c == b'(' {
            break;
        }
        j -= 1;
    }
    if j == prefix.len() {
        return None;
    }
    let ret_raw = prefix[..j].trim();
    if ret_raw.is_empty()
        || !ret_raw
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c.is_whitespace() || c == '*')
    {
        return None;
    }
    let mut ret = ret_raw.to_string();
    let mut name = prefix[j..].to_string();
    let params = s[paren + 1..s.len() - 1].trim();
    let types: Vec<String> = if params.is_empty() || params == "void" {
        Vec::new()
    } else {
        params
            .split(',')
            .filter_map(|part| {
                let part = part.trim();
                if part.is_empty() {
                    None
                } else {
                    Some(match part.rsplit_once(' ') {
                        Some((t, _)) => t.trim().to_string(),
                        None => part.to_string(),
                    })
                }
            })
            .collect()
    };
    if let Some(rest) = name.strip_prefix('*') {
        ret = format!("{ret} *").trim().to_string();
        name = rest.to_string();
    }
    Some((ret, types, name))
}

fn r6c_kind_of(t: Option<&str>) -> &'static str {
    let t = match t {
        Some(v) => v.trim(),
        None => return "unknown",
    };
    if R6C_POINTER_LIKE.contains(&t) || t.contains('*') {
        return "ptr";
    }
    if matches!(
        t,
        "DWORD" | "BOOL" | "UINT" | "INT" | "LONG" | "ULONG" | "WORD" | "BYTE"
            | "HRESULT" | "HANDLE" | "HDC" | "HWND"
    ) {
        return "numeric";
    }
    if t == "void" {
        return "void";
    }
    "unknown"
}

/// Borrowed index over the analyses: owncode/callsite records
/// are referenced, not deep-cloned.  The cloned form retained a
/// second copy of every owncode record and callsite Json for
/// the whole joint fixpoint and was the parent transient RSS
/// peak (~1.2GB at 163k callsites); values read through the
/// index are unchanged.
pub struct AnalysesIndex<'a> {
    pub owncode: HashMap<Key, &'a Json>,
    pub callsites: HashMap<(String, Option<String>), Vec<&'a Json>>,
    pub ordinal_name: Vec<((String, i64), String)>,
    /// (module_lower, export name) -> ordinal-keyed sites, in
    /// ordinal_name order (the Python sites_for scan order).
    pub ordinal_sites: HashMap<Key, Vec<&'a Json>>,
}

impl<'a> AnalysesIndex<'a> {
    pub fn new(analyses: &'a [Json]) -> Self {
        let mut owncode = HashMap::new();
        let mut callsites: HashMap<(String, Option<String>), Vec<&Json>> = HashMap::new();
        let mut ordinal_name = Vec::new();
        for a in analyses {
            let mod_name = fs(a, "module").unwrap_or("").to_lowercase();
            for e in farr(a, "exports") {
                let name = fs(e, "name").or_else(|| fs(e, "key"));
                if let (Some(name), Some(ord)) = (name, fi(e, "ordinal")) {
                    if !name.is_empty() {
                        ordinal_name.push(((mod_name.clone(), ord), name.to_string()));
                    }
                }
            }
            if let Some(oc) = a.get("owncode") {
                for (name, own) in oc.fields() {
                    owncode.insert((mod_name.clone(), name.clone()), own);
                }
            }
            for cs in farr(a, "callsites") {
                let key = (
                    fs(cs, "target_dll").unwrap_or("").to_lowercase(),
                    fs(cs, "target_key").map(|s| s.to_string()),
                );
                callsites.entry(key).or_default().push(cs);
            }
        }
        let mut ordinal_sites: HashMap<Key, Vec<&Json>> = HashMap::new();
        for ((mod_name, ordinal), ename) in &ordinal_name {
            if let Some(sites) = callsites.get(&(
                mod_name.clone(),
                Some(format!("Ordinal_{ordinal}")),
            )) {
                ordinal_sites
                    .entry((mod_name.clone(), ename.clone()))
                    .or_default()
                    .extend(sites.iter().copied());
            }
        }
        AnalysesIndex {
            owncode,
            callsites,
            ordinal_name,
            ordinal_sites,
        }
    }

    pub fn sites_for(&self, module_lower: &str, name: &str) -> Vec<&'a Json> {
        let mut out: Vec<&Json> = self
            .callsites
            .get(&(module_lower.to_string(), Some(name.to_string())))
            .cloned()
            .unwrap_or_default();
        if let Some(sites) = self
            .ordinal_sites
            .get(&(module_lower.to_string(), name.to_string()))
        {
            out.extend(sites.iter().copied());
        }
        out
    }

    pub fn slot_measured_kind(
        &self,
        module_lower: &str,
        name: &str,
        pos: i64,
    ) -> (Option<&'static str>, String) {
        let empty = Json::Obj(Vec::new());
        let oc = self
            .owncode
            .get(&(module_lower.to_string(), name.to_string()))
            .copied()
            .unwrap_or(&empty);
        if ints(farr(oc, "arg_deref")).contains(&pos) {
            return (Some("ptr"), "owncode:arg_deref".to_string());
        }
        if pos >= 4 && ints(farr(oc, "stack_ptr")).contains(&(pos - 4)) {
            return (Some("ptr"), "owncode:stack_ptr".to_string());
        }
        for site in self.sites_for(module_lower, name) {
            let votes: Vec<String> = site
                .get("arg_strong")
                .and_then(|m| m.get(&pos.to_string()))
                .and_then(|v| v.as_arr())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if votes.iter().any(|v| r6c_kind_of(Some(v)) == "ptr") {
                return (Some("ptr"), "callsite:strong-pointer".to_string());
            }
            if let Some(types) = site
                .get("arg_types")
                .and_then(|m| m.get(&pos.to_string()))
            {
                if types
                    .fields()
                    .iter()
                    .any(|(t, c)| r6c_kind_of(Some(t)) == "ptr" && c.truthy())
                    && types
                        .fields()
                        .iter()
                        .all(|(t, _)| R6C_POINTER_LIKE.contains(&t.as_str()))
                {
                    return (Some("ptr"), "callsite:pointer-vote".to_string());
                }
            }
        }
        (None, "unmeasured".to_string())
    }

    pub fn ret_measured_kind(
        &self,
        module_lower: &str,
        name: &str,
    ) -> (Option<&'static str>, String) {
        for site in self.sites_for(module_lower, name) {
            if fb(site, "retval_used_ptr") {
                return (Some("ptr"), "callsite:retval-used-ptr".to_string());
            }
        }
        for site in self.sites_for(module_lower, name) {
            if fb(site, "retval_checked_null") {
                return (Some("ptr"), "callsite:retval-checked-null".to_string());
            }
        }
        (None, "no-return-pointer-evidence".to_string())
    }

    pub fn slot_read(&self, module_lower: &str, name: &str, pos: i64) -> bool {
        let empty = Json::Obj(Vec::new());
        let oc = self
            .owncode
            .get(&(module_lower.to_string(), name.to_string()))
            .copied()
            .unwrap_or(&empty);
        ints(farr(oc, "rbw_regs")).contains(&pos)
            || ints(farr(oc, "arg_deref")).contains(&pos)
            || (pos >= 4 && ints(farr(oc, "stack_ptr")).contains(&(pos - 4)))
    }
}

const AW_EQUIV_PAIRS: [(&str, &str); 7] = [
    ("LPCWSTR", "LPCSTR"),
    ("LPWSTR", "LPSTR"),
    ("PCWSTR", "PCSTR"),
    ("PWSTR", "PSTR"),
    ("WCHAR", "CHAR"),
    ("wchar_t", "char"),
    ("LPWCSTR", "LPCSTR"),
];

fn aw_equiv(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    AW_EQUIV_PAIRS.contains(&(a, b)) || AW_EQUIV_PAIRS.contains(&(b, a))
}

fn aw_counterparts(t: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::from([t.to_string()]);
    for (a, b) in AW_EQUIV_PAIRS {
        if a == t {
            out.insert(b.to_string());
        }
        if b == t {
            out.insert(a.to_string());
        }
    }
    out
}

fn twins_of(baseline: &Json, module: &str, name: &str) -> Vec<(String, Json)> {
    let mut out = Vec::new();
    for (mod_name, exports) in baseline.fields() {
        if mod_name == module {
            continue;
        }
        if let Some(rec) = exports.get(name) {
            out.push((mod_name.clone(), rec.clone()));
        }
    }
    out
}

fn resolve_record(baseline: &Json, module: &str, name: &str) -> Option<Json> {
    if let Some(exports) = baseline.get(module) {
        return exports.get(name).cloned();
    }
    for (m, e) in baseline.fields() {
        if m.to_lowercase() == module.to_lowercase() {
            return e.get(name).cloned();
        }
    }
    None
}

fn source_records(
    baseline: &Json,
    module: &str,
    name: &str,
    extra_sources: &[Key],
) -> Vec<(String, String, Json)> {
    let mut out: Vec<(String, String, Json)> = twins_of(baseline, module, name)
        .into_iter()
        .map(|(m, r)| (m, name.to_string(), r))
        .collect();
    let mut seen: BTreeSet<(String, String)> = out
        .iter()
        .map(|(m, n, _)| (m.to_lowercase(), n.clone()))
        .collect();
    for (tmod, tname) in extra_sources {
        if seen.contains(&(tmod.to_lowercase(), tname.clone())) {
            continue;
        }
        seen.insert((tmod.to_lowercase(), tname.clone()));
        if let Some(rec) = resolve_record(baseline, tmod, tname) {
            out.push((tmod.clone(), tname.clone(), rec));
        }
    }
    out
}

pub struct Change {
    pub module: String,
    pub name: String,
    pub old_proto: Option<String>,
    pub new_proto: Option<String>,
}

fn validate_slot_change(
    change: &Change,
    baseline: &Json,
    idx: &AnalysesIndex<'_>,
    extra_sources: &[Key],
    prior_accepted: &(BTreeSet<(String, String, i64, String)>, BTreeSet<(String, String, String)>),
) -> (bool, String) {
    let old = r6c_parse_prototype(change.old_proto.as_deref());
    let new = r6c_parse_prototype(change.new_proto.as_deref());
    let (old, new) = match (old, new) {
        (Some(o), Some(n)) => (o, n),
        _ => return (false, "unparseable-prototype".to_string()),
    };
    if old.1.len() != new.1.len() {
        return (false, "arity-change-out-of-scope".to_string());
    }
    let diffs: Vec<usize> = (0..old.1.len())
        .filter(|p| old.1[*p] != new.1[*p])
        .collect();
    if diffs.len() != 1 {
        return (false, "multi-slot-change-out-of-scope".to_string());
    }
    let pos = diffs[0] as i64;
    let new_kind = r6c_kind_of(Some(&new.1[pos as usize]));
    if new_kind == "unknown" {
        return (false, "new-type-kind-unknown".to_string());
    }
    let (dst_kind, dst_how) =
        idx.slot_measured_kind(&change.module.to_lowercase(), &change.name, pos);
    if let Some(dst_kind) = dst_kind {
        if dst_kind != new_kind {
            return (
                false,
                format!(
                    "dest-own-body-contradicts: slot {pos} measured {dst_kind} ({dst_how}), change proposes {}",
                    new.1[pos as usize]
                ),
            );
        }
    }
    let mut measured_sources: Vec<String> = Vec::new();
    let mut unmeasured_sources: Vec<String> = Vec::new();
    let prior_slots = &prior_accepted.0;
    for (tmod, tname, trec) in
        source_records(baseline, &change.module, &change.name, extra_sources)
    {
        let tshape = match r6c_parse_prototype(fs(&trec, "prototype")) {
            Some(s) if s.1.len() > pos as usize => s,
            _ => continue,
        };
        let (skind0, show0) = idx.slot_measured_kind(&tmod.to_lowercase(), &tname, pos);
        if skind0 == Some(new_kind)
            && matches!(
                new.1[pos as usize].as_str(),
                "LPVOID" | "LPCVOID" | "PVOID" | "void *"
            )
        {
            measured_sources.push(format!(
                "{tmod}!{tname} ({}, twin-measures-{show0}, files {})",
                fs(&trec, "sig_confidence").unwrap_or("None"),
                tshape.1[pos as usize]
            ));
            continue;
        }
        let aw_mapped = aw_equiv(&tshape.1[pos as usize], &new.1[pos as usize]);
        if tshape.1[pos as usize] != new.1[pos as usize] && !aw_mapped {
            continue;
        }
        let (skind, show) = idx.slot_measured_kind(&tmod.to_lowercase(), &tname, pos);
        if skind == Some(new_kind) {
            measured_sources.push(format!(
                "{tmod}!{tname} ({}, {show}{})",
                fs(&trec, "sig_confidence").unwrap_or("None"),
                if aw_mapped { ", aw-mapped" } else { "" }
            ));
        } else if idx.slot_read(&tmod.to_lowercase(), &tname, pos) {
            measured_sources.push(format!(
                "{tmod}!{tname} ({}, slot-read)",
                fs(&trec, "sig_confidence").unwrap_or("None")
            ));
        } else if aw_counterparts(&new.1[pos as usize]).iter().any(|c| {
            prior_slots.contains(&(tmod.to_lowercase(), tname.clone(), pos, c.clone()))
        }) {
            measured_sources.push(format!(
                "{tmod}!{tname} ({}, prior-accepted)",
                fs(&trec, "sig_confidence").unwrap_or("None")
            ));
        } else {
            unmeasured_sources.push(format!("{tmod}!{tname} (slot-unread)"));
        }
    }
    if !measured_sources.is_empty() {
        return (
            true,
            format!("measured-source: {}", measured_sources.join("; ")),
        );
    }
    if dst_kind == Some(new_kind)
        && new_kind == "ptr"
        && matches!(
            new.1[pos as usize].as_str(),
            "LPVOID" | "LPCVOID" | "PVOID" | "void *"
        )
    {
        return (
            true,
            format!(
                "own-measured-generic-ptr: destination slot {pos} measured ptr ({dst_how}), new type {} is generic",
                new.1[pos as usize]
            ),
        );
    }
    if !unmeasured_sources.is_empty() {
        return (
            false,
            format!(
                "no-measured-source: twin(s) file {} but none measures slot {pos} as {new_kind} ({})",
                new.1[pos as usize],
                unmeasured_sources.join("; ")
            ),
        );
    }
    (false, "no-measured-twin-files-new-type".to_string())
}

fn validate_ret_change(
    change: &Change,
    baseline: &Json,
    idx: &AnalysesIndex<'_>,
    extra_sources: &[Key],
    prior_accepted: &(BTreeSet<(String, String, i64, String)>, BTreeSet<(String, String, String)>),
) -> (bool, String) {
    let old = r6c_parse_prototype(change.old_proto.as_deref());
    let new = r6c_parse_prototype(change.new_proto.as_deref());
    let (_old, new) = match (old, new) {
        (Some(o), Some(n)) => (o, n),
        _ => return (false, "unparseable-prototype".to_string()),
    };
    let new_kind = r6c_kind_of(Some(&new.0));
    if new_kind == "ptr" {
        let prior_rets = &prior_accepted.1;
        for (tmod, tname, trec) in
            source_records(baseline, &change.module, &change.name, extra_sources)
        {
            let tshape = match r6c_parse_prototype(fs(&trec, "prototype")) {
                Some(s) if r6c_kind_of(Some(&s.0)) == "ptr" => s,
                _ => continue,
            };
            let _ = tshape;
            let (rkind, rhow) = idx.ret_measured_kind(&tmod.to_lowercase(), &tname);
            if rkind == Some("ptr") {
                return (
                    true,
                    format!(
                        "measured-ptr-ret-source: {tmod}!{tname} ({}, {rhow})",
                        fs(&trec, "sig_confidence").unwrap_or("None")
                    ),
                );
            }
            if prior_rets.contains(&(tmod.to_lowercase(), tname.clone(), new.0.clone())) {
                return (
                    true,
                    format!(
                        "measured-ptr-ret-source: {tmod}!{tname} ({}, prior-accepted)",
                        fs(&trec, "sig_confidence").unwrap_or("None")
                    ),
                );
            }
        }
        return (
            false,
            "no-measured-ptr-ret-source: no twin files a pointer return with return-pointer evidence"
                .to_string(),
        );
    }
    if new_kind == "numeric" {
        for (tmod, tname, trec) in
            source_records(baseline, &change.module, &change.name, extra_sources)
        {
            if !matches!(fs(&trec, "sig_confidence"), Some("medium") | Some("high")) {
                continue;
            }
            if let Some(tshape) = r6c_parse_prototype(fs(&trec, "prototype")) {
                if tshape.0 == new.0 {
                    return (
                        true,
                        format!(
                            "anchored-numeric-ret-source: {tmod}!{tname} ({})",
                            fs(&trec, "sig_confidence").unwrap_or("None")
                        ),
                    );
                }
            }
        }
        return (
            false,
            format!(
                "no-anchored-twin-files-numeric-ret: no medium/high twin files {} as the return",
                new.0
            ),
        );
    }
    if new_kind != "void" {
        return (false, "non-void-non-ptr-ret-change-out-of-scope".to_string());
    }
    let empty = Json::Obj(Vec::new());
    let oc = idx
        .owncode
        .get(&(change.module.to_lowercase(), change.name.clone()))
        .copied()
        .unwrap_or(&empty);
    if fb(oc, "returns_value") || fb(oc, "saw_return") {
        return (
            false,
            format!(
                "dest-returns-value: owncode returns_value={} saw_return={}",
                fb(oc, "returns_value"),
                fb(oc, "saw_return")
            ),
        );
    }
    for (tmod, trec) in twins_of(baseline, &change.module, &change.name) {
        if !matches!(fs(&trec, "sig_confidence"), Some("medium") | Some("high")) {
            continue;
        }
        let tshape = match r6c_parse_prototype(fs(&trec, "prototype")) {
            Some(s) if r6c_kind_of(Some(&s.0)) == "void" => s,
            _ => continue,
        };
        let _ = tshape;
        let toc = idx
            .owncode
            .get(&(tmod.to_lowercase(), change.name.clone()))
            .copied()
            .unwrap_or(&empty);
        let ev = evidence_of(&trec);
        if ev.iter().any(|t| t == "owncode:no-retval")
            && !fb(toc, "saw_tailcall")
            && !fb(toc, "is_thunk")
            && !fb(toc, "jumpthrough_call_live")
        {
            return (true, format!("measured-void-source: {tmod}!{}", change.name));
        }
    }
    (
        false,
        "no-measured-void-source: no anchored twin files void with return evidence on a non-tail-call body"
            .to_string(),
    )
}

pub fn validate_prototype_parts(
    change: &Change,
    baseline: &Json,
    idx: &AnalysesIndex<'_>,
    extra_sources: &[Key],
    prior_accepted: &(BTreeSet<(String, String, i64, String)>, BTreeSet<(String, String, String)>),
) -> (bool, String, String) {
    let old = r6c_parse_prototype(change.old_proto.as_deref());
    let new = r6c_parse_prototype(change.new_proto.as_deref());
    let (old, new) = match (old, new) {
        (Some(o), Some(n)) => (o, n),
        _ => return (false, "unparseable-prototype".to_string(), "?".to_string()),
    };
    let shared = old.1.len().min(new.1.len());
    let slot_parts: Vec<usize> =
        (0..shared).filter(|p| old.1[*p] != new.1[*p]).collect();
    let ret_diff = old.0 != new.0;
    if slot_parts.is_empty() && !ret_diff {
        return (true, "arity-only".to_string(), "arity-only".to_string());
    }
    let fmt = |types: &[String]| -> String {
        types
            .iter()
            .enumerate()
            .map(|(i, t)| {
                if t == "..." {
                    "...".to_string()
                } else {
                    format!("{t} a{i}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut reasons = Vec::new();
    let mut kind: Option<String> = None;
    for pos in slot_parts {
        let mut synth_types = old.1.clone();
        synth_types[pos] = new.1[pos].clone();
        let synth = Change {
            module: change.module.clone(),
            name: change.name.clone(),
            old_proto: change.old_proto.clone(),
            new_proto: Some(format!("{} {}({});", old.0, old.2, fmt(&synth_types))),
        };
        let (ok, why) =
            validate_slot_change(&synth, baseline, idx, extra_sources, prior_accepted);
        if !ok {
            return (false, format!("slot arg{pos}: {why}"), "slot".to_string());
        }
        reasons.push(format!("slot arg{pos}: {why}"));
        kind = Some("slot".to_string());
    }
    if ret_diff {
        let synth = Change {
            module: change.module.clone(),
            name: change.name.clone(),
            old_proto: change.old_proto.clone(),
            new_proto: Some(format!("{} {}({});", new.0, old.2, fmt(&old.1))),
        };
        let (ok, why) =
            validate_ret_change(&synth, baseline, idx, extra_sources, prior_accepted);
        if !ok {
            return (false, format!("ret: {why}"), "ret".to_string());
        }
        reasons.push(format!("ret: {why}"));
        kind = Some(if kind.as_deref() == Some("slot") {
            "mixed".to_string()
        } else {
            "ret".to_string()
        });
    }
    (true, reasons.join("; "), kind.unwrap_or_else(|| "?".to_string()))
}

/// `apply_joint_fixpoint_pass(analyses, results)` (hint_mode
/// "liveness", max_rounds 5). Returns (changes, stats Json).
pub fn apply_joint_fixpoint_pass(
    analyses: &[Json],
    results: &mut Json,
) -> (Vec<Json>, Json) {
    apply_joint_fixpoint_pass_inner(analyses, results, false, &crate::loso::Mask::new())
}

/// As `apply_joint_fixpoint_pass`, for analyses already run
/// through the forwarder rename (see build_joint_data_inner).
pub fn apply_joint_fixpoint_pass_prerenamed(
    analyses: &[Json],
    results: &mut Json,
) -> (Vec<Json>, Json) {
    apply_joint_fixpoint_pass_inner(analyses, results, true, &crate::loso::Mask::new())
}

/// As `apply_joint_fixpoint_pass_prerenamed`, with a
/// leave-one-source-out mask: masking `twin` removes the
/// twin/bindiff/forward/retfwd cross-entry edges and maps
/// from the constraint graph (see crate::loso).
pub fn apply_joint_fixpoint_pass_prerenamed_masked(
    analyses: &[Json],
    results: &mut Json,
    loso_mask: &crate::loso::Mask,
) -> (Vec<Json>, Json) {
    apply_joint_fixpoint_pass_inner(analyses, results, true, loso_mask)
}

fn apply_joint_fixpoint_pass_inner(
    analyses: &[Json],
    results: &mut Json,
    prerenamed: bool,
    loso_mask: &crate::loso::Mask,
) -> (Vec<Json>, Json) {
    let loso_twin = crate::loso::masked(loso_mask, "twin");
    let r6c_idx = AnalysesIndex::new(analyses);
    let mut gate_validated = 0i64;
    let mut gate_accepted = 0i64;
    let mut gate_rejected = 0i64;
    let mut gate_reasons: BTreeMap<String, i64> = BTreeMap::new();
    let mut accepted_slots: BTreeSet<(String, String, i64, String)> = BTreeSet::new();
    let mut accepted_rets: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut all_changes: Vec<Json> = Vec::new();
    let mut stats = Json::Obj(Vec::new());
    let mut lift_total = 0i64;
    let mut lift_list: Vec<(Key, Key, i64)> = Vec::new();
    let mut round_changes: Vec<i64> = Vec::new();
    for round in 0..5 {
        let (data, astats) = build_joint_data_inner(analyses, results, "liveness", prerenamed);
        crate::infer_run::rss_trace(&format!("joint:r{round}-data-built"));
        let index = build_index(&data.inference);
        let mut graph = build_graph(&index, &data.ordinal_map, &data);
        crate::infer_run::rss_trace(&format!("joint:r{round}-graph-built"));
        if loso_twin {
            graph.edges.retain(|(_, _, k)| {
                !matches!(k.as_str(), "twin" | "bindiff" | "forward" | "retfwd")
            });
            graph.twins.clear();
            graph.retfwd.clear();
            graph.forward.clear();
            graph.pe_targets.clear();
            graph.n_bindiff_edges = 0;
        }
        let (states, sstats) = joint_solve(&index, &graph, &data);
        crate::infer_run::rss_trace(&format!("joint:r{round}-solved"));
        lift_total += sstats.mode_pin_lifts.len() as i64;
        lift_list.extend(sstats.mode_pin_lifts.iter().cloned());
        let mut changes: Vec<Json> = Vec::new();
        let mut gated: Vec<(Key, Json, Json, Json)> = Vec::new();
        for key in index.keys() {
            let record = &index[key];
            if !matches!(fs(record, "sig_confidence"), Some("low") | Some("none")) {
                continue;
            }
            let (new_record, entry, _reason) =
                decide(key, record, &states[key], &index, &graph, &data);
            if let (Some(new_record), Some(entry)) = (new_record, entry) {
                if let Some(slot) = crate::infer::entry_mut(results, &key.0, &key.1) {
                    *slot = new_record.clone();
                }
                changes.push(entry.clone());
                gated.push((key.clone(), record.clone(), new_record, entry));
            }
        }
        let mut kept: Vec<Json> = Vec::new();
        for (key, old_rec, new_rec, entry) in gated {
            if fs(&old_rec, "prototype") == fs(&new_rec, "prototype") {
                kept.push(entry);
                continue;
            }
            let ch = Change {
                module: key.0.clone(),
                name: key.1.clone(),
                old_proto: fs(&old_rec, "prototype").map(|s| s.to_string()),
                new_proto: fs(&new_rec, "prototype").map(|s| s.to_string()),
            };
            let mut extra: BTreeSet<Key> = graph
                .twins
                .get(&key)
                .map(|v| v.iter().cloned().collect())
                .unwrap_or_default();
            for map in [&graph.forward, &graph.retfwd, &graph.pe_targets] {
                if let Some(tgt) = map.get(&key) {
                    extra.insert(tgt.clone());
                }
            }
            let extra_vec: Vec<Key> = extra.into_iter().collect();
            let (ok, why, kind) = validate_prototype_parts(
                &ch,
                &data.inference,
                &r6c_idx,
                &extra_vec,
                &(accepted_slots.clone(), accepted_rets.clone()),
            );
            gate_validated += 1;
            if ok {
                gate_accepted += 1;
                let old_shape = r6c_parse_prototype(fs(&old_rec, "prototype"));
                let new_shape = r6c_parse_prototype(fs(&new_rec, "prototype"));
                if let (Some(old_shape), Some(new_shape)) = (old_shape, new_shape) {
                    let shared = old_shape.1.len().min(new_shape.1.len());
                    for pos in 0..shared {
                        if old_shape.1[pos] != new_shape.1[pos] {
                            accepted_slots.insert((
                                key.0.to_lowercase(),
                                key.1.clone(),
                                pos as i64,
                                new_shape.1[pos].clone(),
                            ));
                        }
                    }
                    if old_shape.0 != new_shape.0 {
                        accepted_rets.insert((
                            key.0.to_lowercase(),
                            key.1.clone(),
                            new_shape.0.clone(),
                        ));
                    }
                }
                let tags: Vec<&str> = match kind.as_str() {
                    "slot" => vec![TAG_SLOT],
                    "ret" => vec![TAG_RET],
                    "mixed" => vec![TAG_SLOT, TAG_RET],
                    _ => vec![],
                };
                if let Some(slot) = crate::infer::entry_mut(results, &key.0, &key.1) {
                    let mut ev = evidence_of(slot);
                    for tag in tags {
                        if !ev.iter().any(|t| t == tag) {
                            ev.push(tag.to_string());
                        }
                    }
                    set_evidence(slot, ev);
                }
                kept.push(entry);
            } else {
                gate_rejected += 1;
                *gate_reasons.entry(why).or_insert(0) += 1;
                if let Some(slot) = crate::infer::entry_mut(results, &key.0, &key.1) {
                    *slot = old_rec.clone();
                }
            }
        }
        changes = kept;
        for (mod_name, key, tag) in &data.thunk_tags {
            if let Some(rec) = crate::infer::entry_mut(results, mod_name, key) {
                let mut ev = evidence_of(rec);
                if !ev.contains(tag) {
                    ev.push(tag.clone());
                    set_evidence(rec, ev);
                }
            }
        }
        let mut lift_sorted: Vec<Vec<String>> = lift_list
            .iter()
            .map(|(d, s, t)| {
                vec![d.0.clone(), d.1.clone(), s.0.clone(), s.1.clone(), t.to_string()]
            })
            .collect();
        lift_sorted.sort();
        stats = obj(vec![
            (
                "adapter",
                Json::Obj(
                    astats
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::int(*v)))
                        .collect(),
                ),
            ),
            ("n_edges", Json::int(sstats.n_edges)),
            (
                "n_edges_by_kind",
                Json::Obj(
                    sstats
                        .n_edges_by_kind
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::int(*v)))
                        .collect(),
                ),
            ),
            ("n_bindiff_edges", Json::int(graph.n_bindiff_edges)),
            ("n_polymorphic", Json::int(sstats.n_polymorphic)),
            ("widened_sccs", Json::int(sstats.widened_sccs)),
            ("conflicts", Json::int(sstats.conflicts)),
            ("rounds", Json::int(round + 1)),
            (
                "round_changes",
                Json::Arr(
                    round_changes
                        .iter()
                        .chain(std::iter::once(&(changes.len() as i64)))
                        .map(|n| Json::int(*n))
                        .collect(),
                ),
            ),
            (
                "scc_iteration_changes",
                Json::Arr(
                    sstats
                        .scc_iteration_changes
                        .iter()
                        .map(|n| Json::int(*n))
                        .collect(),
                ),
            ),
            (
                "scc_iterations_max",
                Json::int(sstats.scc_iterations_max),
            ),
            (
                "gate",
                obj(vec![
                    ("validated", Json::int(gate_validated)),
                    ("accepted", Json::int(gate_accepted)),
                    ("rejected", Json::int(gate_rejected)),
                    (
                        "rejected_reasons",
                        Json::Obj(
                            gate_reasons
                                .iter()
                                .map(|(k, v)| (k.clone(), Json::int(*v)))
                                .collect(),
                        ),
                    ),
                ]),
            ),
            ("n_mode_pin_lifts", Json::int(lift_total)),
            (
                "mode_pin_lifts",
                Json::Arr(
                    lift_sorted
                        .iter()
                        .map(|row| {
                            Json::Arr(vec![
                                Json::str(&row[0]),
                                Json::str(&row[1]),
                                Json::str(&row[2]),
                                Json::str(&row[3]),
                                Json::int(row[4].parse().unwrap_or(0)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        let n_changes = changes.len();
        round_changes.push(n_changes as i64);
        all_changes.extend(changes);
        if n_changes == 0 {
            break;
        }
    }
    (all_changes, stats)
}
