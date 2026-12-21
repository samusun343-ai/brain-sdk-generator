//! Blindspot / proto-correct / transfer-read adjudication /
//! tier-floor: Rust port of `extract/blindspot.py` (data-export
//! classification + alias adjudication), `extract/proto_correct_r6a.py`,
//! the evidence/decide/apply half of `extract/transfer_read_r7a.py`
//! (the taint classifier itself is `transfer.rs`) and
//! `extract/tier_floor_r17.py`.

use crate::infer::{evidence_of, farr, fb, fi, fs, obj, set_evidence, sorted_keys};
use crate::layers_agree::{owncode_map, retdec_promotion_blocked_r7, MeasuredArgc};
use crate::layers_twin::SectionInfo;
use crate::model::{parse_prototype, Json};
use crate::pe::parse_pe;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

// ---------------------------------------------------------------------------
// blindspot: data exports
// ---------------------------------------------------------------------------

pub struct FlatRow {
    pub module: String,
    pub name: String,
    pub ordinal: i64,
    pub rva: i64,
}

pub fn classify_data_exports(
    rows: &[FlatRow],
    sections_by_module: &HashMap<String, Vec<SectionInfo>>,
    modules: &[(String, Vec<u8>)],
) -> (Vec<Json>, Vec<Json>) {
    // Module bytes for the zero-dominated-bytes check below:
    // data constants can live inside an executable section
    // (cycle53: ws2 in6addr_* at .text head, declared as
    // functions by section-only classification).  A non-forwarder
    // export whose first 16 bytes are >=12 zero bytes cannot be
    // ARM code entry (population check over 7,503 ROM exports:
    // fires only on data, never on a .pdata exact-start function).
    let mut pe_by_module: HashMap<String, (crate::pe::PEFile, &[u8])> =
        HashMap::new();
    for (name, bytes) in modules {
        if let Ok(pe) = parse_pe(bytes) {
            pe_by_module.insert(name.to_lowercase(), (pe, bytes.as_slice()));
        }
    }
    let mut classifications = Vec::new();
    let mut held = Vec::new();
    for row in rows {
        let module = row.module.to_lowercase();
        let sections = sections_by_module.get(&module);
        let section = sections.and_then(|secs| {
            secs.iter()
                .find(|s| s.start <= row.rva && row.rva < s.end)
        });
        let section = match section {
            Some(s) => s,
            None => {
                held.push(obj(vec![
                    ("module", Json::str(&row.module)),
                    ("name", Json::str(&row.name)),
                    ("ordinal", Json::int(row.ordinal)),
                    ("rva", Json::int(row.rva)),
                    ("reason", Json::str("target RVA not in any section")),
                ]));
                continue;
            }
        };
        if section.executable {
            let zero_dominated = row.rva % 2 == 0
                && pe_by_module
                    .get(&module)
                    .and_then(|(pe, bytes)| {
                        pe.read_at_rva(bytes, row.rva as u32, 16).ok()
                    })
                    .map(|b| {
                        b.len() == 16
                            && b.iter().filter(|&&x| x == 0).count() >= 12
                    })
                    .unwrap_or(false);
            if !zero_dominated {
                continue;
            }
            classifications.push(obj(vec![
                ("module", Json::str(&row.module)),
                ("name", Json::str(&row.name)),
                ("ordinal", Json::int(row.ordinal)),
                ("rva", Json::int(row.rva)),
                ("section", Json::str(&section.name)),
                ("kind", Json::str("data")),
                ("basis", Json::str("zero-dominated-bytes")),
            ]));
            continue;
        }
        classifications.push(obj(vec![
            ("module", Json::str(&row.module)),
            ("name", Json::str(&row.name)),
            ("ordinal", Json::int(row.ordinal)),
            ("rva", Json::int(row.rva)),
            ("section", Json::str(&section.name)),
            ("kind", Json::str("data")),
            ("basis", Json::str("section")),
        ]));
    }
    (classifications, held)
}

pub fn apply_data_reclassification(
    inference: &mut Json,
    classifications: &[Json],
) -> (Vec<Json>, Vec<Json>) {
    let mut reclassified = Vec::new();
    let mut missing = Vec::new();
    for item in classifications {
        let module = fs(item, "module").unwrap_or("").to_lowercase();
        let name = fs(item, "name").unwrap_or("").to_string();
        let record = inference
            .get(&module)
            .and_then(|m| m.get(&name))
            .cloned();
        let record = match record {
            Some(r) => r,
            None => {
                let mut m = item.clone();
                m.set("reason", Json::str("no record in inference"));
                missing.push(m);
                continue;
            }
        };
        let tier = fs(&record, "sig_confidence").unwrap_or("none").to_string();
        if fs(&record, "export_kind") == Some("data") {
            continue;
        }
        let mut new_record = record.clone();
        new_record.set("export_kind", Json::str("data"));
        new_record.set(
            "data_section",
            item.get("section").cloned().unwrap_or(Json::Null),
        );
        let declaration = format!("extern unsigned char {name}[];");
        new_record.set("data_declaration", Json::str(&declaration));
        let mut evidence = evidence_of(&record);
        let tag = if fs(item, "basis") == Some("zero-dominated-bytes") {
            "bytes:zero-dominated-data"
        } else {
            "section:data"
        };
        if !evidence.iter().any(|t| t == tag) {
            evidence.push(tag.to_string());
        }
        set_evidence(&mut new_record, evidence);
        if let Some(e) = inference.get_mut(&module).and_then(|m| m.get_mut(&name)) {
            *e = new_record;
        }
        reclassified.push(obj(vec![
            (
                "module",
                item.get("module").cloned().unwrap_or(Json::Null),
            ),
            ("name", Json::str(&name)),
            (
                "ordinal",
                item.get("ordinal").cloned().unwrap_or(Json::Null),
            ),
            ("rva", item.get("rva").cloned().unwrap_or(Json::Null)),
            (
                "section",
                item.get("section").cloned().unwrap_or(Json::Null),
            ),
            ("tier_before", Json::str(&tier)),
            ("tier_after", Json::str(&tier)),
            (
                "prototype_before",
                record.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("data_declaration", Json::str(&declaration)),
        ]));
    }
    (reclassified, missing)
}

/// Data-export size bounds.  The exact size of a data export
/// is not recorded anywhere in the image, but an upper bound
/// is: the distance to the next export target in the same
/// section (or to the section end).  Non-export globals in
/// between make the bound loose, so it is recorded as a bound
/// (`data_size_ub`), never as the size.  For vtable-form
/// mangled exports (`??_7` / `??_8`) the content itself gives
/// the exact size: consecutive words pointing into an
/// executable section, terminated by a non-code word before
/// the bound.  Declaration stays an unsized byte array; the
/// bound/exact values surface in the header note and the
/// manifest, so `sizeof` never overstates.
pub fn apply_data_size_bounds(
    inference: &mut Json,
    analyses: &[Json],
    modules: &[(String, Vec<u8>)],
) -> Vec<Json> {
    // Export target RVAs per module (forwarders excluded:
    // their RVA points at a name string, not an object).
    let mut rvas_by_module: HashMap<String, Vec<i64>> = HashMap::new();
    let mut rva_by_key: HashMap<(String, String), i64> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if !matches!(e.get("forwarder"), None | Some(Json::Null)) {
                continue;
            }
            if let (Some(key), Some(rva)) = (fs(e, "key"), fi(e, "rva")) {
                rvas_by_module.entry(module.clone()).or_default().push(rva);
                rva_by_key.insert((module.clone(), key.to_string()), rva);
            }
        }
    }
    for rvas in rvas_by_module.values_mut() {
        rvas.sort_unstable();
        rvas.dedup();
    }
    let mut pe_by_module: HashMap<String, (crate::pe::PEFile, &[u8])> =
        HashMap::new();
    for (name, bytes) in modules {
        if let Ok(pe) = parse_pe(bytes) {
            pe_by_module.insert(name.to_lowercase(), (pe, bytes.as_slice()));
        }
    }
    let mut changes = Vec::new();
    for module in sorted_keys(inference) {
        let keys = sorted_keys(inference.get(&module).unwrap());
        for key in keys {
            let entry = inference
                .get(&module)
                .and_then(|m| m.get(&key))
                .cloned()
                .unwrap();
            if fs(&entry, "export_kind") != Some("data") {
                continue;
            }
            let Some(&rva) = rva_by_key.get(&(module.to_lowercase(), key.clone()))
            else {
                continue;
            };
            let Some((pe, bytes)) = pe_by_module.get(&module.to_lowercase())
            else {
                continue;
            };
            let Some(section) = pe.sections.iter().find(|sec| {
                let start = sec.virtual_address as i64;
                let end = start + sec.raw_size.max(sec.virtual_size) as i64;
                start <= rva && rva < end
            }) else {
                continue;
            };
            let sec_start = section.virtual_address as i64;
            let sec_end =
                sec_start + section.raw_size.max(section.virtual_size) as i64;
            let next = rvas_by_module
                .get(&module.to_lowercase())
                .and_then(|rvas| {
                    rvas.iter()
                        .copied()
                        .find(|r| *r > rva && *r < sec_end)
                });
            let (ub, basis) = match next {
                Some(n) => (n - rva, "next-export"),
                None => (sec_end - rva, "section-end"),
            };
            if ub <= 0 {
                continue;
            }
            // Vtable content scan for vftable/vbtable exports.
            let mut exact: Option<i64> = None;
            let mut vtable_entries: Option<i64> = None;
            if key.starts_with("??_7") || key.starts_with("??_8") {
                let file_off = section.raw_offset as i64 + (rva - sec_start);
                let mut count: i64 = 0;
                let mut terminated = false;
                while count * 4 + 4 <= ub {
                    let off = (file_off + count * 4) as usize;
                    if off + 4 > bytes.len() {
                        break;
                    }
                    let word = u32::from_le_bytes([
                        bytes[off],
                        bytes[off + 1],
                        bytes[off + 2],
                        bytes[off + 3],
                    ]);
                    // Code pointer: VA (thumb bit allowed)
                    // into an executable section.
                    let target = (word & !1).wrapping_sub(pe.image_base) as i64;
                    let is_code = word != 0
                        && pe.sections.iter().any(|sec| {
                            sec.characteristics & 0x2000_0000 != 0
                                && target >= sec.virtual_address as i64
                                && target
                                    < sec.virtual_address as i64
                                        + sec.raw_size.max(sec.virtual_size)
                                            as i64
                        });
                    if !is_code {
                        terminated = true;
                        break;
                    }
                    count += 1;
                }
                if terminated && count >= 1 {
                    exact = Some(count * 4);
                    vtable_entries = Some(count);
                }
            }
            let mut new_record = entry.clone();
            new_record.set("data_rva", Json::int(rva));
            new_record.set("data_size_ub", Json::int(ub));
            new_record.set("data_size_ub_basis", Json::str(basis));
            if let Some(exact) = exact {
                new_record.set("data_size_exact", Json::int(exact));
            }
            if let Some(n) = vtable_entries {
                new_record.set("data_vtable_entries", Json::int(n));
            }
            let mut evidence = evidence_of(&entry);
            let tag = format!("data:size-ub-{ub}");
            if !evidence.contains(&tag) {
                evidence.push(tag);
            }
            if let Some(exact) = exact {
                let tag = format!("data:size-exact-{exact}");
                if !evidence.contains(&tag) {
                    evidence.push(tag);
                }
            }
            set_evidence(&mut new_record, evidence);
            if let Some(e) =
                inference.get_mut(&module).and_then(|m| m.get_mut(&key))
            {
                *e = new_record;
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("rva", Json::int(rva)),
                ("section", Json::str(&section.name)),
                ("data_size_ub", Json::int(ub)),
                ("data_size_ub_basis", Json::str(basis)),
                (
                    "data_size_exact",
                    exact.map(Json::int).unwrap_or(Json::Null),
                ),
                (
                    "data_vtable_entries",
                    vtable_entries.map(Json::int).unwrap_or(Json::Null),
                ),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// blindspot: alias adjudication
// ---------------------------------------------------------------------------

fn strip_semi(proto: &str) -> &str {
    let p = proto.trim();
    p.strip_suffix(';').unwrap_or(p)
}

fn measured_argc_tags(evidence: &[String]) -> bool {
    for tag in evidence {
        if tag.starts_with("owncode:prologue-") {
            return true;
        }
        // ^(nand:)?callsites:\d+-agree$
        let t = tag.strip_prefix("nand:").unwrap_or(tag);
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(num) = rest.strip_suffix("-agree") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    return true;
                }
            }
        }
        if tag.starts_with("r6:mechanism:p6-sealed-") {
            return true;
        }
    }
    false
}

pub fn is_placeholder_prototype(record: &Json) -> bool {
    let proto = fs(record, "prototype").unwrap_or("");
    let (ret, _types, argc) = parse_prototype(strip_semi(proto));
    if !matches!(ret.as_deref(), Some("void *") | Some("void")) || argc != Some(0) {
        return false;
    }
    !measured_argc_tags(&evidence_of(record))
}

const NAMED_POINTER_TYPES: &[&str] = &[
    "LPVOID", "LPCVOID", "PVOID", "LPSTR", "LPWSTR", "LPCSTR", "LPCWSTR", "LPBYTE",
    "LPCBYTE", "LPTSTR", "LPCTSTR", "LPDWORD", "LPWORD",
];
const GENERIC_POINTER_TYPES: &[&str] = &["LPVOID", "LPCVOID", "PVOID", "void *"];

fn is_pointer_type(t: Option<&str>) -> bool {
    match t {
        None => false,
        Some(t) => t.contains('*') || NAMED_POINTER_TYPES.contains(&t),
    }
}

fn return_pointer_evidence(evidence: &[String]) -> bool {
    evidence.iter().any(|tag| {
        tag.starts_with("ir:context-retuse-nullcmp")
            || tag == "retval:checked-null"
            || tag == "retval:stored"
    })
}

fn retval_written_concrete(evidence: &[String]) -> bool {
    for tag in evidence {
        if let Some(writers) = tag.strip_prefix("ir:function-retval-written:") {
            if writers
                .split(',')
                .any(|w| matches!(w, "call" | "load" | "const"))
            {
                return true;
            }
        }
    }
    false
}

fn specificity(ret: Option<&str>, types: &[Option<String>]) -> i64 {
    let wildcard = |t: Option<&str>| matches!(t, None | Some("DWORD") | Some("void *") | Some("void"));
    let mut n = if wildcard(ret) { 0 } else { 1 };
    for t in types {
        if !wildcard(t.as_deref()) {
            n += 1;
        }
    }
    n
}

fn rebuild_prototype_blind(ret: &str, types: &[Option<String>], name: &str) -> String {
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
        .map(|(i, t)| {
            format!(
                "{} a{i}",
                t.as_deref().unwrap_or("").replace(" *", "*")
            )
        })
        .collect();
    format!("{head}({});", args.join(", "))
}

struct ParsedMember {
    name: String,
    prototype: Option<Json>,
    tier: Option<Json>,
    evidence: Vec<String>,
    ret: Option<String>,
    types: Vec<String>,
    argc: Option<i64>,
    placeholder: bool,
}

fn verdict(
    status: &str,
    module: &Json,
    rva: &Json,
    changes: Vec<Json>,
    reason: String,
    blocking: Option<&str>,
) -> Json {
    obj(vec![
        ("status", Json::str(status)),
        ("module", module.clone()),
        ("rva", rva.clone()),
        ("changes", Json::Arr(changes)),
        ("reason", Json::str(&reason)),
        (
            "blocking",
            blocking.map(Json::str).unwrap_or(Json::Null),
        ),
    ])
}

fn adopt(
    module: &Json,
    rva: &Json,
    parsed: &[ParsedMember],
    canon_ret: &str,
    canon_types: &[Option<String>],
    reason: String,
) -> Json {
    let mut changes = Vec::new();
    for p in parsed {
        let types_opt: Vec<Option<String>> =
            p.types.iter().map(|t| Some(t.clone())).collect();
        if p.ret.as_deref() == Some(canon_ret) && types_opt == canon_types {
            continue;
        }
        let after = rebuild_prototype_blind(canon_ret, canon_types, &p.name);
        changes.push(obj(vec![
            ("name", Json::str(&p.name)),
            (
                "prototype_before",
                p.prototype.clone().unwrap_or(Json::Null),
            ),
            ("prototype_after", Json::str(&after)),
            ("tier_before", p.tier.clone().unwrap_or(Json::Null)),
            ("tier_after", p.tier.clone().unwrap_or(Json::Null)),
        ]));
    }
    obj(vec![
        ("status", Json::str("reconciled")),
        ("module", module.clone()),
        ("rva", rva.clone()),
        (
            "canonical",
            obj(vec![
                ("ret", Json::str(canon_ret)),
                (
                    "types",
                    Json::Arr(
                        canon_types
                            .iter()
                            .map(|t| t.as_ref().map(|s| Json::str(s)).unwrap_or(Json::Null))
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "specificity",
            Json::int(specificity(Some(canon_ret), canon_types)),
        ),
        ("changes", Json::Arr(changes)),
        ("reason", Json::str(&reason)),
        ("blocking", Json::Null),
    ])
}

fn adjudicate_alias_group(module: &Json, rva: &Json, members: &[Json]) -> Json {
    let mut parsed: Vec<ParsedMember> = Vec::new();
    for member in members {
        let proto = fs(member, "prototype").unwrap_or("");
        let (ret, types, argc) = parse_prototype(strip_semi(proto));
        // is_placeholder_prototype(member) reads member.prototype /
        // member.sig_evidence; the member dict carries evidence
        // under "evidence", so sig_evidence is absent there.
        let placeholder = {
            let (r2, _t2, a2) = parse_prototype(strip_semi(proto));
            matches!(r2.as_deref(), Some("void *") | Some("void"))
                && a2 == Some(0)
                && !measured_argc_tags(&evidence_of(member))
        };
        parsed.push(ParsedMember {
            name: fs(member, "name").unwrap_or("?").to_string(),
            prototype: member.get("prototype").cloned(),
            tier: member.get("tier").cloned(),
            evidence: farr(member, "evidence")
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            ret,
            types,
            argc: argc.map(|a| a as i64),
            placeholder,
        });
    }
    let unparseable: Vec<&ParsedMember> = parsed.iter().filter(|p| p.ret.is_none()).collect();
    if !unparseable.is_empty() {
        let names: Vec<&str> = unparseable.iter().map(|p| p.name.as_str()).collect();
        return verdict(
            "held",
            module,
            rva,
            vec![],
            format!("unparseable prototype for {}", names.join(", ")),
            Some("unparseable-prototype"),
        );
    }
    let measured: Vec<usize> = (0..parsed.len())
        .filter(|i| !parsed[*i].placeholder)
        .collect();
    let placeholders: Vec<usize> = (0..parsed.len())
        .filter(|i| parsed[*i].placeholder)
        .collect();
    if measured.is_empty() {
        return verdict(
            "agree",
            module,
            rva,
            vec![],
            "all members are the unknown placeholder".into(),
            None,
        );
    }
    let shapes: BTreeSet<(String, Vec<String>)> = measured
        .iter()
        .map(|i| {
            (
                parsed[*i].ret.clone().unwrap(),
                parsed[*i].types.clone(),
            )
        })
        .collect();
    if shapes.len() == 1 {
        if placeholders.is_empty() {
            return verdict(
                "agree",
                module,
                rva,
                vec![],
                "measured members agree".into(),
                None,
            );
        }
        let (ret, types) = shapes.iter().next().unwrap();
        let types_opt: Vec<Option<String>> =
            types.iter().map(|t| Some(t.clone())).collect();
        return adopt(
            module,
            rva,
            &parsed,
            ret,
            &types_opt,
            "placeholder member(s) adopt the measured shape".into(),
        );
    }
    let arities: BTreeSet<Option<i64>> = measured.iter().map(|i| parsed[*i].argc).collect();
    if arities.len() > 1 {
        let parts: Vec<String> = measured
            .iter()
            .map(|i| format!("{}={}", parsed[*i].name, parsed[*i].argc.unwrap_or(0)))
            .collect();
        return verdict(
            "held",
            module,
            rva,
            vec![],
            format!("measured arities disagree: {}", parts.join(", ")),
            Some("arity-conflict"),
        );
    }
    let argc = arities.iter().next().copied().flatten().unwrap_or(0);
    let mut all_evidence: Vec<String> = Vec::new();
    for p in &parsed {
        all_evidence.extend(p.evidence.iter().cloned());
    }
    let rets: BTreeSet<String> = measured
        .iter()
        .map(|i| parsed[*i].ret.clone().unwrap())
        .collect();
    let (canon_ret, ret_reason): (String, String) = if rets.len() == 1 {
        let r = rets.iter().next().unwrap().clone();
        let reason = format!("return agrees ({r})");
        (r, reason)
    } else {
        let mut canon: Option<(String, String)> = None;
        let rets_set: BTreeSet<&str> = rets.iter().map(|s| s.as_str()).collect();
        if rets_set == BTreeSet::from(["void", "DWORD"])
            || rets_set.is_subset(&BTreeSet::from(["void", "DWORD", "void *"]))
        {
            let nonvoid: Vec<&String> = rets.iter().filter(|r| *r != "void").collect();
            if retval_written_concrete(&all_evidence) {
                let c = if nonvoid.len() == 1 {
                    nonvoid[0].clone()
                } else {
                    "DWORD".to_string()
                };
                let reason =
                    format!("void loses: return value observed written ({c})");
                canon = Some((c, reason));
            }
        }
        if canon.is_none() && rets_set == BTreeSet::from(["DWORD", "BOOL"]) {
            canon = Some((
                "BOOL".into(),
                "BOOL is the more-determined 32-bit return (DWORD is the wildcard)".into(),
            ));
        }
        if canon.is_none()
            && rets_set.is_subset(&BTreeSet::from(["DWORD", "LPVOID", "void *"]))
            && return_pointer_evidence(&all_evidence)
        {
            canon = Some((
                "LPVOID".into(),
                "return checked against NULL / stored: pointer return".into(),
            ));
        }
        match canon {
            Some(v) => v,
            None => {
                let sorted: Vec<&str> = rets.iter().map(|s| s.as_str()).collect();
                return verdict(
                    "held",
                    module,
                    rva,
                    vec![],
                    format!(
                        "return types disagree with no discriminating device evidence: {}",
                        sorted.join(", ")
                    ),
                    Some("return-conflict"),
                );
            }
        }
    };
    let mut canon_types: Vec<Option<String>> = Vec::new();
    let mut arg_reasons: Vec<String> = Vec::new();
    for i in 0..argc {
        let col: BTreeSet<Option<String>> = measured
            .iter()
            .map(|m| parsed[*m].types.get(i as usize).cloned())
            .collect();
        if col.len() == 1 {
            canon_types.push(col.iter().next().cloned().unwrap());
            continue;
        }
        let ptr_types: Vec<Option<String>> = col
            .iter()
            .filter(|t| is_pointer_type(t.as_deref()))
            .cloned()
            .collect();
        if ptr_types.len() == 1
            && col.contains(&Some("DWORD".to_string()))
            && col.len() == 2
        {
            let ptr = ptr_types[0].clone().unwrap();
            if !GENERIC_POINTER_TYPES.contains(&ptr.as_str()) {
                return verdict(
                    "held",
                    module,
                    rva,
                    vec![],
                    format!(
                        "string-pointer vs DWORD at a{i} ({ptr} vs DWORD): encoding not decidable"
                    ),
                    Some("string-pointer-conflict"),
                );
            }
            if all_evidence
                .iter()
                .any(|t| t.contains("callsites:const1-refutes-ptr"))
            {
                return verdict(
                    "held",
                    module,
                    rva,
                    vec![],
                    format!("const-1 refutes pointer at a{i} but {ptr} claims pointer"),
                    Some("pointer-refuted"),
                );
            }
            let ptr_members: Vec<usize> = measured
                .iter()
                .copied()
                .filter(|m| parsed[*m].types.get(i as usize) == Some(&ptr))
                .collect();
            let usable = ptr_members.iter().any(|m| {
                matches!(
                    parsed[*m].tier.as_ref().and_then(|t| t.as_str()),
                    Some("medium") | Some("high")
                )
            });
            if !usable {
                return verdict(
                    "held",
                    module,
                    rva,
                    vec![],
                    format!("pointer {ptr} at a{i} rests on a low/none member only"),
                    Some("weak-pointer-claim"),
                );
            }
            canon_types.push(Some(ptr.clone()));
            arg_reasons.push(format!(
                "a{i}: {ptr} over DWORD (generic pointer, usable member, no refutation)"
            ));
            continue;
        }
        if ptr_types.len() > 1 {
            let sorted: Vec<String> = col
                .iter()
                .map(|t| t.clone().unwrap_or_default())
                .collect();
            return verdict(
                "held",
                module,
                rva,
                vec![],
                format!(
                    "argument {i} has conflicting pointer types: {}",
                    sorted.join(", ")
                ),
                Some("arg-conflict"),
            );
        }
        let sorted: Vec<String> = col
            .iter()
            .map(|t| t.clone().unwrap_or_else(|| "?".to_string()))
            .collect();
        return verdict(
            "held",
            module,
            rva,
            vec![],
            format!(
                "argument {i} types disagree with no reconciliation rule: {}",
                sorted.join(", ")
            ),
            Some("arg-conflict"),
        );
    }
    let mut reason_bits = vec![ret_reason];
    reason_bits.extend(arg_reasons);
    if !placeholders.is_empty() {
        reason_bits.push("placeholder member(s) adopt the shape".into());
    }
    let reason = reason_bits
        .iter()
        .filter(|b| !b.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    adopt(module, rva, &parsed, &canon_ret, &canon_types, reason)
}

pub fn build_alias_groups(analyses: &[Json]) -> Vec<Json> {
    let mut groups: BTreeMap<(String, i64), Vec<String>> = BTreeMap::new();
    for a in analyses {
        let module = match fs(a, "module") {
            Some(m) if !m.is_empty() => m,
            _ => continue,
        };
        for exp in farr(a, "exports") {
            let name = match fs(exp, "name") {
                Some(n) if !n.is_empty() => n,
                _ => continue,
            };
            let rva = match fi(exp, "rva") {
                Some(r) => r,
                None => continue,
            };
            if exp.get("is_forwarder").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            if fs(exp, "export_kind") == Some("data") {
                continue;
            }
            groups
                .entry((module.to_lowercase(), rva))
                .or_default()
                .push(name.to_string());
        }
    }
    let mut out = Vec::new();
    for ((module, rva), names) in groups {
        if names.len() < 2 {
            continue;
        }
        let mut names = names;
        names.sort();
        out.push(obj(vec![
            ("module", Json::str(&module)),
            ("rva", Json::str(&format!("{rva:#x}"))),
            (
                "names",
                Json::Arr(names.iter().map(|n| Json::str(n)).collect()),
            ),
        ]));
    }
    out
}

pub fn apply_alias_adjudication(inference: &mut Json, groups: &[Json]) -> Json {
    let mut verdicts: Vec<Json> = Vec::new();
    for group in groups {
        let module = fs(group, "module").unwrap_or("").to_lowercase();
        let mut members: Vec<Json> = Vec::new();
        for name_json in farr(group, "names") {
            let name = match name_json.as_str() {
                Some(n) => n,
                None => continue,
            };
            let record = inference.get(&module).and_then(|m| m.get(name)).cloned();
            let record = match record {
                Some(r) => r,
                None => continue,
            };
            members.push(obj(vec![
                ("name", Json::str(name)),
                (
                    "prototype",
                    record.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                (
                    "tier",
                    record.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "evidence",
                    Json::Arr(
                        evidence_of(&record)
                            .into_iter()
                            .map(Json::Str)
                            .collect(),
                    ),
                ),
                (
                    "source",
                    record.get("sig_source").cloned().unwrap_or(Json::Null),
                ),
            ]));
        }
        let module_json = group.get("module").cloned().unwrap_or(Json::Null);
        let rva_json = group.get("rva").cloned().unwrap_or(Json::Null);
        let mut verdict = adjudicate_alias_group(&module_json, &rva_json, &members);
        let names: Vec<Json> = members
            .iter()
            .map(|m| Json::str(fs(m, "name").unwrap_or("")))
            .collect();
        verdict.set("names", Json::Arr(names));
        if fs(&verdict, "status") == Some("reconciled") {
            for change in farr(&verdict, "changes").to_vec() {
                let name = fs(&change, "name").unwrap_or("").to_string();
                let after = fs(&change, "prototype_after").unwrap_or("").to_string();
                if let Some(record) =
                    inference.get_mut(&module).and_then(|m| m.get_mut(&name))
                {
                    let mut new_record = record.clone();
                    new_record.set("prototype", Json::str(&after));
                    let mut evidence = evidence_of(record);
                    if !evidence.iter().any(|t| t == "alias:canonical-shape") {
                        evidence.push("alias:canonical-shape".to_string());
                    }
                    set_evidence(&mut new_record, evidence);
                    *record = new_record;
                }
            }
        }
        verdicts.push(verdict);
    }
    let count = |status: &str| {
        verdicts
            .iter()
            .filter(|v| fs(v, "status") == Some(status))
            .count() as i64
    };
    obj(vec![
        ("verdicts", Json::Arr(verdicts.clone())),
        ("reconciled", Json::int(count("reconciled"))),
        ("held", Json::int(count("held"))),
        ("agree", Json::int(count("agree"))),
    ])
}

// ---------------------------------------------------------------------------
// proto_correct_r6a
// ---------------------------------------------------------------------------

pub fn prefix_k(regs: &[i64]) -> Option<i64> {
    let s: BTreeSet<i64> = regs.iter().copied().collect();
    if s.is_empty() {
        return None;
    }
    let k = s.iter().max().unwrap() + 1;
    if s == (0..k).collect::<BTreeSet<_>>() {
        Some(k)
    } else {
        None
    }
}

/// `^(ret)\s+(name)\((params)\);$` over the stripped prototype.
fn proto_re_match(prototype: &str) -> Option<(String, String, String)> {
    let s = prototype.trim();
    let s = s.strip_suffix(';')?;
    if !s.ends_with(')') {
        return None;
    }
    // name is \S+ right before '('; ret is lazy .+? before \s+.
    // Try '(' positions: params = between first viable '(' and
    // final ')'. Python regex: ret lazy, name \S+ (greedy but
    // cannot cross whitespace or '('... \S includes '('!).
    // Equivalent practical parse: split at last whitespace run
    // before the parameter list's '('.
    let open = s.find('(')?;
    let head = &s[..open];
    // head = "ret name" with name = last \S+ token, but name may
    // contain '(' in pathological cases; prototypes here don't.
    let head_trim = head.trim_end();
    let name_start = head_trim
        .rfind(|c: char| c.is_whitespace())
        .map(|i| i + 1)?;
    let ret = head_trim[..name_start].trim_end().to_string();
    let name = head_trim[name_start..].to_string();
    if ret.is_empty() || name.is_empty() {
        return None;
    }
    // \s+ between ret and name required; also no whitespace
    // between name and '(' is allowed by \S+ greedy? Actually
    // regex name \S+ then \( directly: head_trim ensures that.
    let params = s[open + 1..s.len() - 1].to_string();
    Some((ret, name, params))
}

pub fn parse_prototype_argc(prototype: &str) -> Option<i64> {
    if prototype.is_empty() {
        return None;
    }
    let (_ret, _name, params) = proto_re_match(prototype)?;
    let inner = params.trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    Some(
        inner
            .split(',')
            .filter(|p| !p.trim().is_empty())
            .count() as i64,
    )
}

pub fn rewrite_prototype(prototype: &str, new_argc: i64) -> Option<String> {
    if prototype.is_empty() {
        return None;
    }
    let (ret, name, params) = proto_re_match(prototype)?;
    let inner = params.trim();
    let mut params: Vec<String> = if inner.is_empty() || inner == "void" {
        Vec::new()
    } else {
        inner
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    };
    if params.len() as i64 >= new_argc {
        return None;
    }
    for i in params.len() as i64..new_argc {
        params.push(format!("DWORD a{i}"));
    }
    Some(format!("{ret} {name}({});", params.join(", ")))
}

/// Counter.most_common semantics: modal by count, ties broken by
/// first encounter (insertion order of `counts`).
pub fn modal_of(counts: &[(i64, i64)]) -> (Option<i64>, i64, i64) {
    if counts.is_empty() {
        return (None, 0, 0);
    }
    let mut best = counts[0];
    for it in &counts[1..] {
        if it.1 > best.1 {
            best = *it;
        }
    }
    (Some(best.0), best.1, counts.iter().map(|c| c.1).sum())
}

pub fn k_twin_module(module: &str) -> String {
    if let Some(rest) = module.strip_prefix("k.") {
        rest.to_string()
    } else {
        format!("k.{module}")
    }
}

fn qemu_veto(pass_argcs: &[i64], k: i64) -> bool {
    pass_argcs.iter().any(|a| *a < k)
}

/// Evidence bundle for proto-correct / transfer-read (typed form
/// of the Python dict; only fields the decide functions read).
#[derive(Debug, Clone, Default)]
pub struct CorrectionEvidence {
    pub ghidra_used: Option<i64>,
    pub ghidra_mode: Option<String>,
    /// Own-signature-gate fields: targeted argc_used and the
    /// owncode union (rbw + passthrough-forwarded) prefix length.
    pub targeted_used: Option<i64>,
    pub own_union_k: Option<i64>,
    pub ghidra_decompile_ok: Option<bool>,
    pub is_stub: bool,
    pub is_thunk: bool,
    pub is_tailcall_alias: bool,
    pub rbw_regs: Vec<i64>,
    pub passthrough_forwarded: Vec<i64>,
    pub live_at_call: Vec<i64>,
    pub callsite_counts: Vec<(i64, i64)>,
    pub site_callers: Vec<String>,
    pub qemu_pass_argcs: Vec<i64>,
    pub twin_qemu_pass_argcs: Vec<i64>,
    // transfer-read extras
    pub filed: Option<i64>,
    pub union_k: Option<i64>,
    pub extended_k: Option<i64>,
    pub union_regs: Vec<i64>,
    pub extended_regs: Vec<i64>,
    pub passthrough_target_rva: Option<i64>,
    pub export_rva: Option<i64>,
}

fn ints_of(v: Option<&Json>) -> Vec<i64> {
    v.and_then(|x| x.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default()
}

struct SiteAgg {
    counts: Vec<(i64, i64)>,
    callers: BTreeSet<String>,
}

fn collect_sites(analyses: &[Json]) -> HashMap<(String, String), SiteAgg> {
    let mut sites: HashMap<(String, String), SiteAgg> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for cs in farr(a, "callsites") {
            let tgt = (
                fs(cs, "target_dll").unwrap_or("").to_lowercase(),
                fs(cs, "target_key").unwrap_or("").to_string(),
            );
            let entry = sites.entry(tgt).or_insert_with(|| SiteAgg {
                counts: Vec::new(),
                callers: BTreeSet::new(),
            });
            if let Some(argc) = fi(cs, "argc") {
                match entry.counts.iter_mut().find(|(k, _)| *k == argc) {
                    Some((_, c)) => *c += 1,
                    None => entry.counts.push((argc, 1)),
                }
            }
            entry.callers.insert(mod_.clone());
        }
    }
    sites
}

fn qemu_by_key(rows: &[Json]) -> HashMap<(String, String), Vec<i64>> {
    let mut out: HashMap<(String, String), Vec<i64>> = HashMap::new();
    for r in rows {
        let res = farr(r, "result_ret");
        if res.first().and_then(|v| v.as_str()) != Some("PASS") {
            continue;
        }
        let tc = r.get("test_call").cloned().unwrap_or(Json::Obj(vec![]));
        let argc = match fi(&tc, "argc") {
            Some(a) => a,
            None => continue,
        };
        let key = (
            fs(r, "module").unwrap_or("").to_lowercase(),
            fs(r, "name").unwrap_or("").to_string(),
        );
        out.entry(key).or_default().push(argc);
    }
    out
}

fn twin_qemu(
    mod_lower: &str,
    name: &str,
    body_hash: &HashMap<(String, String), String>,
    qemu: &HashMap<(String, String), Vec<i64>>,
) -> Vec<i64> {
    let mut twin_keys: BTreeSet<(String, String)> =
        [(k_twin_module(mod_lower), name.to_string())].into_iter().collect();
    if let Some(h) = body_hash.get(&(mod_lower.to_string(), name.to_string())) {
        for ((m2, n2), h2) in body_hash {
            if n2 == name && h2 == h {
                twin_keys.insert((m2.clone(), n2.clone()));
            }
        }
    }
    let mut out = Vec::new();
    for key in twin_keys {
        if let Some(v) = qemu.get(&key) {
            out.extend(v.iter().copied());
        }
    }
    out
}

pub fn build_evidence_bundles(
    results: &Json,
    analyses: &[Json],
    ghidra_argc: &Json,
    qemu_pass_rows: &[Json],
) -> BTreeMap<(String, String), CorrectionEvidence> {
    let owncode = owncode_map(analyses);
    let mut body_hash: HashMap<(String, String), String> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(oc) = a.get("owncode") {
            for (key, own) in oc.fields() {
                if let Some(h) = fs(own, "body_hash") {
                    if !h.is_empty() {
                        body_hash.insert((mod_.clone(), key.clone()), h.to_string());
                    }
                }
            }
        }
    }
    let sites = collect_sites(analyses);
    let qemu = qemu_by_key(qemu_pass_rows);
    let mut evidence = BTreeMap::new();
    for (mod_, recs) in results.fields() {
        let mod_lower = mod_.to_lowercase();
        let ghidra_map = ghidra_argc.get(&mod_lower).cloned().unwrap_or(Json::Obj(vec![]));
        for (name, record) in recs.fields() {
            let filed = parse_prototype_argc(fs(record, "prototype").unwrap_or(""));
            let g = ghidra_map.get(name).cloned().unwrap_or(Json::Obj(vec![]));
            let g_used = fi(&g, "argc_used");
            let own = owncode
                .get(&(mod_lower.clone(), name.clone()))
                .copied();
            // Own union prefix length (rbw + passthrough-forwarded).
            let own_union_k = own.and_then(|o| {
                let union: BTreeSet<i64> = ints_of(o.get("rbw_regs"))
                    .into_iter()
                    .chain(ints_of(o.get("passthrough_forwarded")))
                    .collect();
                let vec: Vec<i64> = union.into_iter().collect();
                prefix_k(&vec)
            });
            let (filed, g_used) = match (filed, g_used) {
                (Some(f), Some(g)) if g > f => (f, g),
                // Own-signature gate: the candidate arity comes
                // from the owncode union prefix, not from a
                // full-mode decompiler signature.
                (Some(f), gu)
                    if crate::layers_agree::own_sig_gate_enabled()
                        && own_union_k.map(|k| k > f).unwrap_or(false) =>
                {
                    (f, gu.unwrap_or(0))
                }
                _ => continue,
            };
            let _ = filed;
            let site = sites.get(&(mod_lower.clone(), name.clone()));
            evidence.insert(
                (mod_.clone(), name.clone()),
                CorrectionEvidence {
                    ghidra_used: Some(g_used),
                    ghidra_mode: fs(&g, "ghidra_mode").map(|s| s.to_string()),
                    targeted_used: fi(&g, "argc_used"),
                    own_union_k,
                    ghidra_decompile_ok: g.get("decompile_ok").and_then(|v| v.as_bool()),
                    is_stub: own.map(|o| fb(o, "is_stub")).unwrap_or(false),
                    is_thunk: own.map(|o| fb(o, "is_thunk")).unwrap_or(false),
                    is_tailcall_alias: own
                        .map(|o| fb(o, "is_tailcall_alias"))
                        .unwrap_or(false),
                    rbw_regs: ints_of(own.and_then(|o| o.get("rbw_regs"))),
                    passthrough_forwarded: ints_of(
                        own.and_then(|o| o.get("passthrough_forwarded")),
                    ),
                    live_at_call: ints_of(own.and_then(|o| o.get("live_at_call"))),
                    callsite_counts: site.map(|s| s.counts.clone()).unwrap_or_default(),
                    site_callers: site
                        .map(|s| s.callers.iter().cloned().collect())
                        .unwrap_or_default(),
                    qemu_pass_argcs: qemu
                        .get(&(mod_lower.clone(), name.clone()))
                        .cloned()
                        .unwrap_or_default(),
                    twin_qemu_pass_argcs: twin_qemu(&mod_lower, name, &body_hash, &qemu),
                    ..Default::default()
                },
            );
        }
    }
    evidence
}

pub struct Decision {
    pub rule: &'static str,
    pub old_argc: i64,
    pub new_argc: i64,
    pub evidence: Json,
}

pub fn decide_proto_correct(record: &Json, ev: &CorrectionEvidence) -> Option<Decision> {
    let filed = parse_prototype_argc(fs(record, "prototype").unwrap_or(""))?;
    // Own-signature gate: k is the owncode union prefix length;
    // the body forwards argument k-1 untouched to a callee
    // (passthrough), reads/forwards exactly the prefix 0..k-1,
    // and no decompiler witness sees an argument at or beyond k
    // (targeted argc_used within 1..=k) -- the own-engine
    // reconstruction of a committed k-parameter signature.
    // Full-mode entries can only come from a user-supplied
    // --ghidra-argc map now (internal derivation is
    // targeted-only); they keep the original full-mode path
    // below, everything else goes through the own gate.
    let own_k = if crate::layers_agree::own_sig_gate_enabled()
        && ev.ghidra_mode.as_deref() != Some("full")
    {
        ev.own_union_k.filter(|k| *k > filed)
    } else {
        None
    };
    let k = match own_k {
        Some(k) => {
            if ev.ghidra_decompile_ok != Some(true) {
                return None;
            }
            match ev.targeted_used {
                Some(t) if (1..=k).contains(&t) => {}
                _ => return None,
            }
            if ev.passthrough_forwarded.iter().max() != Some(&(k - 1)) {
                return None;
            }
            k
        }
        None => {
            let k = ev.ghidra_used?;
            if k <= filed {
                return None;
            }
            if ev.ghidra_mode.as_deref() != Some("full")
                || ev.ghidra_decompile_ok != Some(true)
            {
                return None;
            }
            k
        }
    };
    if ev.is_stub || ev.is_thunk || ev.is_tailcall_alias {
        return None;
    }
    if qemu_veto(&ev.qemu_pass_argcs, k) || qemu_veto(&ev.twin_qemu_pass_argcs, k) {
        return None;
    }
    let (modal, modal_n, total) = modal_of(&ev.callsite_counts);
    if let Some(m) = modal {
        if m != k {
            return None;
        }
    }
    let union: BTreeSet<i64> = ev
        .rbw_regs
        .iter()
        .chain(ev.passthrough_forwarded.iter())
        .copied()
        .collect();
    let union_vec: Vec<i64> = union.iter().copied().collect();
    if prefix_k(&union_vec) == Some(k) {
        return Some(Decision {
            rule: "r-uni",
            old_argc: filed,
            new_argc: k,
            evidence: obj(vec![
                ("ghidra_used", Json::int(k)),
                (
                    "union_regs",
                    Json::Arr(union_vec.iter().map(|v| Json::int(*v)).collect()),
                ),
                (
                    "callsite_modal",
                    modal.map(Json::int).unwrap_or(Json::Null),
                ),
                ("callsite_n", Json::int(total)),
            ]),
        });
    }
    let counts = &ev.callsite_counts;
    if modal == Some(k)
        && total >= 2
        && ev.site_callers.len() >= 2
        && (modal_n as f64) / (total as f64) >= 2.0 / 3.0
        && !counts.is_empty()
        && counts.iter().map(|c| c.0).max().unwrap()
            - counts.iter().map(|c| c.0).min().unwrap()
            <= 1
        && k <= 4
    {
        let have: BTreeSet<i64> = ev
            .rbw_regs
            .iter()
            .chain(ev.live_at_call.iter())
            .copied()
            .collect();
        if (0..k).all(|r| have.contains(&r)) {
            let mut callers = ev.site_callers.clone();
            callers.sort();
            return Some(Decision {
                rule: "r-cs",
                old_argc: filed,
                new_argc: k,
                evidence: obj(vec![
                    ("ghidra_used", Json::int(k)),
                    ("callsite_modal", Json::int(k)),
                    ("callsite_n", Json::int(total)),
                    (
                        "callsite_callers",
                        Json::Arr(callers.iter().map(|c| Json::str(c)).collect()),
                    ),
                ]),
            });
        }
    }
    None
}

pub fn apply_proto_corrections(
    results: &mut Json,
    evidence: &BTreeMap<(String, String), CorrectionEvidence>,
) -> (Vec<Json>, Json) {
    let mut corrections = Vec::new();
    for ((module, name), ev) in evidence {
        let record = match results.get(module).and_then(|m| m.get(name)).cloned() {
            Some(r) => r,
            None => continue,
        };
        let decision = match decide_proto_correct(&record, ev) {
            Some(d) => d,
            None => continue,
        };
        let new_proto = match rewrite_prototype(
            fs(&record, "prototype").unwrap_or(""),
            decision.new_argc,
        ) {
            Some(p) => p,
            None => continue,
        };
        let mut new_record = record.clone();
        new_record.set("prototype", Json::str(&new_proto));
        let mut tags = evidence_of(&new_record);
        tags.push(format!("proto-correct:r6a:{}", decision.rule));
        set_evidence(&mut new_record, tags);
        new_record.set(
            "proto_correct_r6a",
            obj(vec![
                ("rule", Json::str(decision.rule)),
                (
                    "old_prototype",
                    record.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("old_argc", Json::int(decision.old_argc)),
                ("new_argc", Json::int(decision.new_argc)),
                ("evidence", decision.evidence.clone()),
            ]),
        );
        if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(name)) {
            *e = new_record;
        }
        corrections.push(obj(vec![
            ("module", Json::str(module)),
            ("name", Json::str(name)),
            ("rule", Json::str(decision.rule)),
            (
                "old_prototype",
                record.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            ("old_argc", Json::int(decision.old_argc)),
            ("new_argc", Json::int(decision.new_argc)),
            (
                "confidence",
                record.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("evidence", decision.evidence),
        ]));
    }
    let by_rule = obj(vec![
        (
            "r-uni",
            Json::int(
                corrections
                    .iter()
                    .filter(|c| fs(c, "rule") == Some("r-uni"))
                    .count() as i64,
            ),
        ),
        (
            "r-cs",
            Json::int(
                corrections
                    .iter()
                    .filter(|c| fs(c, "rule") == Some("r-cs"))
                    .count() as i64,
            ),
        ),
    ]);
    let stats = obj(vec![
        ("corrections", Json::int(corrections.len() as i64)),
        ("by_rule", by_rule),
    ]);
    (corrections, stats)
}

// ---------------------------------------------------------------------------
// transfer-read evidence + decide + apply
// ---------------------------------------------------------------------------

pub fn build_transfer_read_evidence(
    results: &Json,
    analyses: &[Json],
    qemu_pass_rows: &[Json],
) -> BTreeMap<(String, String), CorrectionEvidence> {
    let owncode = owncode_map(analyses);
    let mut body_hash: HashMap<(String, String), String> = HashMap::new();
    let mut exports_rva: HashMap<(String, String), Option<i64>> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let Some(k) = fs(e, "key") {
                exports_rva.insert((mod_.clone(), k.to_string()), fi(e, "rva"));
            }
        }
        if let Some(oc) = a.get("owncode") {
            for (key, own) in oc.fields() {
                if let Some(h) = fs(own, "body_hash") {
                    if !h.is_empty() {
                        body_hash.insert((mod_.clone(), key.clone()), h.to_string());
                    }
                }
            }
        }
    }
    let sites = collect_sites(analyses);
    let qemu = qemu_by_key(qemu_pass_rows);
    let mut evidence = BTreeMap::new();
    for (mod_, recs) in results.fields() {
        let mod_lower = mod_.to_lowercase();
        for (name, record) in recs.fields() {
            let filed = match parse_prototype_argc(fs(record, "prototype").unwrap_or("")) {
                Some(f) => f,
                None => continue,
            };
            let own = owncode.get(&(mod_lower.clone(), name.clone())).copied();
            let rbw = ints_of(own.and_then(|o| o.get("rbw_regs")));
            let fwd = ints_of(own.and_then(|o| o.get("passthrough_forwarded")));
            let jt = ints_of(own.and_then(|o| o.get("jumpthrough_call_live")));
            let strong: BTreeSet<i64> = rbw.iter().chain(fwd.iter()).copied().collect();
            let extended: BTreeSet<i64> = strong.iter().chain(jt.iter()).copied().collect();
            let strong_vec: Vec<i64> = strong.iter().copied().collect();
            let k = match prefix_k(&strong_vec) {
                Some(k) => k,
                None => continue,
            };
            let mut k_max = 0i64;
            for j in 1..5 {
                if (0..j).all(|r| extended.contains(&r)) {
                    k_max = j;
                } else {
                    break;
                }
            }
            if k_max <= filed {
                continue;
            }
            let site = sites.get(&(mod_lower.clone(), name.clone()));
            evidence.insert(
                (mod_.clone(), name.clone()),
                CorrectionEvidence {
                    is_stub: own.map(|o| fb(o, "is_stub")).unwrap_or(false),
                    is_thunk: own.map(|o| fb(o, "is_thunk")).unwrap_or(false),
                    is_tailcall_alias: own
                        .map(|o| fb(o, "is_tailcall_alias"))
                        .unwrap_or(false),
                    rbw_regs: rbw,
                    passthrough_forwarded: fwd,
                    live_at_call: ints_of(own.and_then(|o| o.get("live_at_call"))),
                    callsite_counts: site.map(|s| s.counts.clone()).unwrap_or_default(),
                    site_callers: site
                        .map(|s| s.callers.iter().cloned().collect())
                        .unwrap_or_default(),
                    qemu_pass_argcs: qemu
                        .get(&(mod_lower.clone(), name.clone()))
                        .cloned()
                        .unwrap_or_default(),
                    twin_qemu_pass_argcs: twin_qemu(&mod_lower, name, &body_hash, &qemu),
                    filed: Some(filed),
                    union_k: Some(k),
                    extended_k: Some(k_max),
                    union_regs: strong_vec,
                    extended_regs: extended.iter().copied().collect(),
                    passthrough_target_rva: own
                        .and_then(|o| fi(o, "passthrough_target_rva")),
                    export_rva: exports_rva
                        .get(&(mod_lower.clone(), name.clone()))
                        .copied()
                        .flatten(),
                    ..Default::default()
                },
            );
        }
    }
    evidence
}

pub fn decide_transfer_read(
    record: &Json,
    ev: &CorrectionEvidence,
    verdicts: &HashMap<String, String>,
) -> Option<Decision> {
    let filed = parse_prototype_argc(fs(record, "prototype").unwrap_or(""))?;
    let k = ev.union_k?;
    let k_max = ev.extended_k.unwrap_or(k);
    if k_max <= filed {
        return None;
    }
    if ev.is_stub || ev.is_thunk || ev.is_tailcall_alias {
        return None;
    }
    let strong: BTreeSet<i64> = ev.union_regs.iter().copied().collect();
    let extended: BTreeSet<i64> = if ev.extended_regs.is_empty() {
        strong.clone()
    } else {
        ev.extended_regs.iter().copied().collect()
    };
    let per_reg: Vec<Option<String>> = (0..4)
        .map(|i| verdicts.get(&format!("r{i}")).cloned())
        .collect();
    let mut k_prime = 0i64;
    for j in 1..5 {
        if !(0..j).all(|r| extended.contains(&r)) {
            break;
        }
        if (0..j).all(|i| per_reg[i as usize].as_deref() == Some("read")) {
            k_prime = j;
        } else {
            break;
        }
    }
    if k_prime <= filed {
        return None;
    }
    let (modal, _modal_n, _total) = modal_of(&ev.callsite_counts);
    if k_prime > k && modal != Some(k_prime) {
        return None;
    }
    for i in k_prime..4 {
        if per_reg[i as usize].as_deref() == Some("read") {
            return None;
        }
        if strong.contains(&i) && per_reg[i as usize].as_deref() == Some("unknown") {
            return None;
        }
    }
    if qemu_veto(&ev.qemu_pass_argcs, k_prime)
        || qemu_veto(&ev.twin_qemu_pass_argcs, k_prime)
    {
        return None;
    }
    if let Some(m) = modal {
        if m != k_prime {
            return None;
        }
    }
    let per_reg_json = Json::Obj(
        (0..4)
            .map(|i| {
                (
                    format!("r{i}"),
                    per_reg[i as usize]
                        .as_ref()
                        .map(|s| Json::str(s))
                        .unwrap_or(Json::Null),
                )
            })
            .collect(),
    );
    Some(Decision {
        rule: "r-tr",
        old_argc: filed,
        new_argc: k_prime,
        evidence: obj(vec![
            ("union_k", Json::int(k)),
            ("extended_k", Json::int(k_max)),
            ("prefix_k", Json::int(k_prime)),
            (
                "union_regs",
                Json::Arr(
                    strong
                        .iter()
                        .map(|v| Json::int(*v))
                        .collect::<Vec<_>>(),
                ),
            ),
            (
                "extended_regs",
                Json::Arr(
                    extended
                        .iter()
                        .map(|v| Json::int(*v))
                        .collect::<Vec<_>>(),
                ),
            ),
            ("per_reg_verdicts", per_reg_json),
            (
                "callsite_modal",
                modal.map(Json::int).unwrap_or(Json::Null),
            ),
            (
                "passthrough_target_rva",
                ev.passthrough_target_rva
                    .map(Json::int)
                    .unwrap_or(Json::Null),
            ),
        ]),
    })
}

pub fn apply_transfer_read_corrections(
    results: &mut Json,
    evidence: &BTreeMap<(String, String), CorrectionEvidence>,
    verdicts_by_key: &HashMap<(String, String), HashMap<String, String>>,
) -> (Vec<Json>, Json, Vec<Json>) {
    let mut corrections = Vec::new();
    let mut blocked = Vec::new();
    for ((module, name), ev) in evidence {
        let record = match results.get(module).and_then(|m| m.get(name)).cloned() {
            Some(r) => r,
            None => continue,
        };
        let empty = HashMap::new();
        let verdicts = verdicts_by_key
            .get(&(module.to_lowercase(), name.clone()))
            .unwrap_or(&empty);
        let decision = decide_transfer_read(&record, ev, verdicts);
        let decision = match decision {
            Some(d) => d,
            None => {
                let union_k = ev.union_k.unwrap_or(0);
                let per_reg = Json::Obj(
                    (0..union_k)
                        .map(|i| {
                            (
                                format!("r{i}"),
                                verdicts
                                    .get(&format!("r{i}"))
                                    .map(|s| Json::str(s))
                                    .unwrap_or(Json::Null),
                            )
                        })
                        .collect(),
                );
                blocked.push(obj(vec![
                    ("module", Json::str(module)),
                    ("name", Json::str(name)),
                    (
                        "filed",
                        ev.filed.map(Json::int).unwrap_or(Json::Null),
                    ),
                    (
                        "union_k",
                        ev.union_k.map(Json::int).unwrap_or(Json::Null),
                    ),
                    ("per_reg_verdicts", per_reg),
                    ("reason", Json::str("verdict-not-read-or-veto")),
                ]));
                continue;
            }
        };
        let new_proto = match rewrite_prototype(
            fs(&record, "prototype").unwrap_or(""),
            decision.new_argc,
        ) {
            Some(p) => p,
            None => continue,
        };
        let mut new_record = record.clone();
        new_record.set("prototype", Json::str(&new_proto));
        let mut tags = evidence_of(&new_record);
        tags.push(format!("transfer-read:r7a:{}", decision.rule));
        set_evidence(&mut new_record, tags);
        new_record.set(
            "transfer_read_r7a",
            obj(vec![
                ("rule", Json::str(decision.rule)),
                (
                    "old_prototype",
                    record.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("old_argc", Json::int(decision.old_argc)),
                ("new_argc", Json::int(decision.new_argc)),
                ("evidence", decision.evidence.clone()),
            ]),
        );
        if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(name)) {
            *e = new_record;
        }
        corrections.push(obj(vec![
            ("module", Json::str(module)),
            ("name", Json::str(name)),
            ("rule", Json::str(decision.rule)),
            (
                "old_prototype",
                record.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            ("old_argc", Json::int(decision.old_argc)),
            ("new_argc", Json::int(decision.new_argc)),
            (
                "confidence",
                record.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("evidence", decision.evidence),
        ]));
    }
    let stats = obj(vec![
        ("corrections", Json::int(corrections.len() as i64)),
        ("candidates", Json::int(evidence.len() as i64)),
        ("blocked", Json::int(blocked.len() as i64)),
        (
            "by_rule",
            obj(vec![("r-tr", Json::int(corrections.len() as i64))]),
        ),
    ]);
    (corrections, stats, blocked)
}

// ---------------------------------------------------------------------------
// tier floor
// ---------------------------------------------------------------------------

const TF_BLOCK: &[&str] = &[
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "forwarder:",
];

fn passthrough_call_origin_row(own: &Json) -> Option<Vec<Option<i64>>> {
    let fwd = own.get("passthrough_forwarded")?.as_arr()?;
    let consumed = own.get("passthrough_consumed")?.as_arr()?;
    let fwd_s: BTreeSet<i64> = fwd.iter().filter_map(|v| v.as_i64()).collect();
    let cons_s: BTreeSet<i64> = consumed.iter().filter_map(|v| v.as_i64()).collect();
    let live_rows = farr(own, "call_live");
    let origin_rows = farr(own, "call_arg_origin");
    let mut matches: Vec<Vec<Option<i64>>> = Vec::new();
    for (live_entry, origin_entry) in live_rows.iter().zip(origin_rows.iter()) {
        let live_arr = match live_entry.as_arr() {
            Some(a) if a.len() >= 2 => a,
            _ => continue,
        };
        let origin_arr = match origin_entry.as_arr() {
            Some(a) if a.len() >= 2 => a,
            _ => continue,
        };
        let live: BTreeSet<i64> = live_arr[1]
            .as_arr()
            .map(|r| r.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default();
        if live.intersection(&cons_s).copied().collect::<BTreeSet<_>>() == fwd_s {
            if let Some(origins) = origin_arr[1].as_arr() {
                if origins.len() == 4 {
                    matches.push(origins.iter().map(|v| v.as_i64()).collect());
                }
            }
        }
    }
    if matches.len() != 1 {
        return None;
    }
    Some(matches.into_iter().next().unwrap())
}

fn derived_excess_holds(own: &Json, new_argc: i64, pt_argc: i64) -> (bool, String) {
    let fwd: Option<BTreeSet<i64>> = own
        .get("passthrough_forwarded")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|v| v.as_i64()).collect());
    match fwd {
        Some(s) if s == (0..new_argc).collect::<BTreeSet<_>>() => {}
        _ => return (false, "forwarded set is not the corrected prefix".into()),
    }
    let consumed: Option<BTreeSet<i64>> = own
        .get("passthrough_consumed")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|v| v.as_i64()).collect());
    match consumed {
        Some(s) if s == (0..pt_argc).collect::<BTreeSet<_>>() => {}
        _ => return (false, "consumed set is not the passthrough prefix".into()),
    }
    let origins = match passthrough_call_origin_row(own) {
        Some(o) => o,
        None => return (false, "passthrough call origin row not unique".into()),
    };
    for j in new_argc..pt_argc {
        if j as usize >= origins.len() {
            return (false, "origin row too short for excess slot".into());
        }
        if origins[j as usize] == Some(j) {
            return (
                false,
                format!("excess slot r{j} carries incoming r{j} at the passthrough call"),
            );
        }
    }
    (true, "excess slots are wrapper-computed, not incoming".into())
}

pub fn floor_eligible(
    record: &Json,
    correction: &Json,
    own: Option<&Json>,
    retdec_argc: Option<i64>,
    ghidra_used: Option<i64>,
    measured: Option<i64>,
) -> (bool, String) {
    let old_argc = fi(correction, "old_argc");
    let new_argc = fi(correction, "new_argc");
    let (old_argc, new_argc) = match (old_argc, new_argc) {
        (Some(o), Some(n)) => (o, n),
        _ => return (false, "correction argc unknown".into()),
    };
    if new_argc <= old_argc {
        return (false, "correction did not raise argc".into());
    }
    if fs(record, "sig_confidence") != Some("low") {
        return (false, "tier is not low".into());
    }
    if fs(record, "export_kind") == Some("data") {
        return (false, "data export".into());
    }
    if parse_prototype_argc(fs(record, "prototype").unwrap_or("")) != Some(new_argc) {
        return (false, "current prototype argc != corrected argc".into());
    }
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return (false, "no owncode".into()),
    };
    if fi(own, "argc").is_none() {
        return (false, "no own-code argc".into());
    }
    if fs(own, "wrapper_shape").unwrap_or("none") != "none" {
        return (false, "wrapper body".into());
    }
    let evidence = evidence_of(record);
    if evidence
        .iter()
        .any(|t| TF_BLOCK.iter().any(|b| t.contains(b)))
    {
        return (false, "block tag present".into());
    }
    let layer_agrees = retdec_argc == Some(old_argc) || ghidra_used == Some(old_argc);
    if !layer_agrees {
        return (false, "no layer agreed on old argc".into());
    }
    if let Some(m) = measured {
        if m > new_argc {
            return (false, "qemu measured past corrected argc".into());
        }
    }
    let pt_argc = match fi(own, "passthrough_argc") {
        Some(v) => v,
        None => return (false, "no verified forwarding count".into()),
    };
    let floor_arm = if pt_argc == new_argc {
        "exact"
    } else if pt_argc > new_argc {
        let (ok, why) = derived_excess_holds(own, new_argc, pt_argc);
        if !ok {
            return (
                false,
                format!("correction did not consume the forwarding: {why}"),
            );
        }
        "derived-excess"
    } else {
        return (false, "correction exceeds the verified forwarding".into());
    };
    let ev = correction.get("evidence").cloned().unwrap_or(Json::Obj(vec![]));
    if let Some(union_k) = fi(&ev, "union_k") {
        if new_argc > union_k {
            return (false, "correction extends past strong union".into());
        }
    }
    if retdec_argc != Some(old_argc) {
        return (false, "retdec did not agree on old argc".into());
    }
    let (blocked, reason) = retdec_promotion_blocked_r7(
        Some(old_argc),
        retdec_argc,
        Some(own),
        ghidra_used,
        measured,
    );
    if !blocked {
        return (false, "guard did not block the old promotion".into());
    }
    if reason != "passthrough-r7" {
        return (
            false,
            format!("guard blocked for another reason: {reason}"),
        );
    }
    if floor_arm == "exact" {
        (true, "guard-withheld agreement consumed by correction".into())
    } else {
        (
            true,
            "guard-withheld agreement consumed by correction; excess slots derived in wrapper"
                .into(),
        )
    }
}

pub fn apply_tier_floor_corrections(
    results: &mut Json,
    analyses: &[Json],
    corrections: &[Json],
    retdec_argc: Option<&Json>,
    ghidra_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
) -> (Vec<Json>, Vec<Json>, Json) {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for c in corrections {
        let (mod_, name) = match (fs(c, "module"), fs(c, "name")) {
            (Some(m), Some(n)) => (m.to_string(), n.to_string()),
            _ => continue,
        };
        let record = match results.get(&mod_).and_then(|m| m.get(&name)).cloned() {
            Some(r) => r,
            None => continue,
        };
        let mod_lower = mod_.to_lowercase();
        let r_argc = retdec_argc
            .and_then(|r| r.get(&mod_lower))
            .and_then(|m| m.get(&name))
            .and_then(|v| v.as_i64());
        let g_entry = ghidra_argc
            .and_then(|g| g.get(&mod_lower))
            .and_then(|m| m.get(&name))
            .cloned();
        let g_used = match &g_entry {
            Some(Json::Obj(_)) => fi(g_entry.as_ref().unwrap(), "argc_used"),
            Some(v) => v.as_i64(),
            None => None,
        };
        let m_argc = measured_argc.and_then(|m| m.get(&(mod_lower.clone(), name.clone())).copied());
        let own = owncode.get(&(mod_lower.clone(), name.clone())).copied();
        let (ok, reason) = floor_eligible(&record, c, own, r_argc, g_used, m_argc);
        if !ok {
            held.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("name", Json::str(&name)),
                ("rule", c.get("rule").cloned().unwrap_or(Json::Null)),
                ("reason", Json::str(&reason)),
            ]));
            continue;
        }
        let tag = format!("round17:tier-floor:{}", fs(c, "rule").unwrap_or(""));
        let mut new_record = record.clone();
        let mut tags = evidence_of(&new_record);
        if !tags.contains(&tag) {
            tags.push(tag.clone());
        }
        set_evidence(&mut new_record, tags);
        new_record.set("sig_confidence", Json::str("medium"));
        if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&name)) {
            *e = new_record;
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("name", Json::str(&name)),
            ("rule", c.get("rule").cloned().unwrap_or(Json::Null)),
            (
                "floor_arm",
                Json::str(if reason.contains("derived in wrapper") {
                    "derived-excess"
                } else {
                    "exact"
                }),
            ),
            (
                "old_prototype",
                record.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            (
                "new_prototype",
                record.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("old_argc", c.get("old_argc").cloned().unwrap_or(Json::Null)),
            ("new_argc", c.get("new_argc").cloned().unwrap_or(Json::Null)),
            ("old_tier", Json::str("low")),
            ("new_tier", Json::str("medium")),
            (
                "retdec_argc",
                r_argc.map(Json::int).unwrap_or(Json::Null),
            ),
            (
                "ghidra_argc_used",
                g_used.map(Json::int).unwrap_or(Json::Null),
            ),
            (
                "passthrough_argc",
                own.and_then(|o| fi(o, "passthrough_argc"))
                    .map(Json::int)
                    .unwrap_or(Json::Null),
            ),
            ("reason", Json::str(&reason)),
            ("tags_added", Json::Arr(vec![Json::str(&tag)])),
        ]));
    }
    let stats = obj(vec![
        ("changes", Json::int(changes.len() as i64)),
        ("held", Json::int(held.len() as i64)),
        ("candidates", Json::int(corrections.len() as i64)),
    ]);
    (changes, held, stats)
}

// silence unused warnings for helpers kept for parity
#[allow(dead_code)]
fn _unused(_: &HashSet<String>) {
    let _ = sorted_keys;
}
