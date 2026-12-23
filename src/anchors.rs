//! Original-evidence anchors (R5 / P49 stages 1-2): parallel,
//! record-only provenance for evidence tags.
//!
//! Evidence tag strings are unchanged and no rule, weight,
//! gate or display reads these anchors; they exist so that
//! provenance can be machine-checked at original-evidence
//! granularity instead of family granularity (Q7 measured
//! 22/101,733 tags carrying a re-identifiable reference).
//!
//! Stage 1 covers the two largest families:
//! - `callsites`: the set of call sites targeting the export,
//!   each `(caller_module, caller_rva, SITE_CALL)`;
//! - `owncode`: the export body entry
//!   `(module, export_rva & !1, SITE_BODY)`, only when an
//!   owncode analysis of a non-forwarder body exists.
//!
//! Stage 2 (cycle 30) adds:
//! - `retdec` / `ghidra` / `pseudo`: the same body site as
//!   `owncode` with kind SITE_RETDEC / SITE_GHIDRA /
//!   SITE_PSEUDO, present only when the entry carries a tag
//!   of that family and a body anchor exists.  Same
//!   `(module, rva)` with a different kind is deliberately
//!   machine-readable as *the same original evidence* read
//!   by a different analyzer, not an independent vote
//!   (cycle 30 consumption measurement: collapsing these
//!   is what drops 2,067/5,757 semi-circular entries to
//!   one original-evidence class).
//! - `demangle`: `(module, ordinal, SITE_EXPORT_SLOT)` when
//!   the entry carries a demangle/mangled tag.  The second
//!   field is the export-table ordinal slot, NOT an RVA
//!   (the name string's RVA is not recorded by the current
//!   analysis); the slot is the re-identifiable reference.
//! - `contract`: empty through stage 2 (the table site was
//!   not recorded; substituting the body site would make
//!   the provenance false).  Stage 3 (cycle 36) records the
//!   real sites, kind-tagged so the evidence grade stays
//!   machine-readable: kind 7 = static descriptor info-table
//!   entry actually read (psl-info / psl-marshal), kind 8 =
//!   dynamic-registration info-table entry actually read
//!   (may be BSS-reconstructed from proven stores; the site
//!   is the table entry in its owner module), kind 9 =
//!   stream-family co-occurrence export slots (the verb-set
//!   family in the same module/prefix).  Kind 9 anchors the
//!   co-occurrence evidence only: the stream contract argc
//!   value itself comes from the engine-internal contract
//!   table, and the anchor must not be read as device
//!   evidence for that value.  Derived contract-shaped tags
//!   (family-reconcile, twin-agreement, final-witness
//!   stream rules) get no contract anchor.  Propagated
//!   psl/stream tags (moved to another entry by twin/donor
//!   layers) keep an empty contract anchor: the site
//!   belongs to the entry the table was read for.
//! - `forwarded` (cycle 70, W5): forwarder exports carry
//!   evidence cloned from the donor entry, so every
//!   original-evidence family above is empty for them
//!   unless callers target the forwarder directly.  Kind 10
//!   records the donor slot `(target_module, ordinal)`
//!   from the export-table forwarder string so the
//!   attribution target is machine-readable.  It is a
//!   derived reference, not an original-evidence class:
//!   the donor's anchors are the one vote.
//! - `contract` kinds 11/12 (cycle 70, W5): provider
//!   registration-table entry and in-family dispatch sites
//!   recorded by the provider gate (see
//!   SITE_PROVIDER_TABLE / SITE_PROVIDER_DISPATCH).
//! - `final_witness`: always empty, explicitly.  It is a
//!   derived layer and has no original evidence by design,
//!   like display/twin/derived-layer.
//!
//! - `per_tag_external` (cycle 242, AJ2/P92): for an
//!   unmatched per-tag record whose generation-time
//!   provenance sites lie outside the receiver's own
//!   callsite set (clone/propagation receivers), the donor
//!   side reference itself, `[[caller_module, caller_rva,
//!   multiplicity], ...]`, recorded only when the
//!   multiplicities sum to the tag's claimed count, at
//!   least one site is external to the receiver, and every
//!   site exists in the anchor index's callsite universe
//!   (fail closed otherwise).  This is lineage of the same
//!   original evidence, not an independent vote, and no
//!   type decision or display reads it; the receiver's
//!   `per_tag` record stays empty (unmatched), so no
//!   coverage claim expands.
//!
//! Honest limitation: for aggregate (census) tags the anchor
//! set is the family's contributing-candidate site set, a
//! superset of the sites that produced that exact tag.
//! Per-tag site attribution is a later refinement.
//! Derived families (display/twin/derived-layer/...) get no
//! anchor by design: attaching one would be self-reinforcing.
//!
//! The index is built from the layer analyses after LOSO
//! stripping, so a masked source yields empty anchors for
//! that family automatically.

use crate::model::Json;
use std::collections::{BTreeMap, BTreeSet};

pub const SITE_CALL: i64 = 1;
pub const SITE_BODY: i64 = 2;
pub const SITE_RETDEC: i64 = 3;
pub const SITE_GHIDRA: i64 = 4;
pub const SITE_PSEUDO: i64 = 5;
/// Second field is the export ordinal slot, not an RVA.
pub const SITE_EXPORT_SLOT: i64 = 6;
/// Descriptor info-table entry RVA in its owner module
/// (stage 3): the entry the psl-info/marshal reading came
/// from.  Second field is an RVA.
pub const SITE_DESCRIPTOR_INFO: i64 = 7;
/// Dynamic-registration info-table entry RVA in its owner
/// module (stage 3).  Second field is an RVA.
pub const SITE_DYNREG_INFO: i64 = 8;
/// Stream-family co-occurrence export slot (stage 3).
/// Second field is the export ordinal slot, not an RVA.
/// Anchors family co-occurrence only, not the contract
/// argc value (engine-internal table; see module docs).
pub const SITE_STREAM_FAMILY_SLOT: i64 = 9;
/// Forwarder target export slot (cycle 70, W5): the export
/// is a PE forwarder and its evidence tags are cloned from
/// the donor entry, so the original-evidence sites belong
/// to the donor, not to this entry.  This anchor records
/// the attribution target `(target_module, ordinal)` from
/// the export-table forwarder string.  It is a derived
/// reference, NOT an original-evidence class: it must not
/// be counted as an independent vote (the donor's anchors
/// are the evidence, one vote total).
pub const SITE_FORWARDED_SLOT: i64 = 10;
/// Provider registration-table entry (cycle 70, W5): the
/// `{name, handler}` pair for this slot in the table the
/// provider contract was derived from.  Second field is
/// the entry RVA in the table owner module.  Recorded by
/// the provider gate via `sig_contract_sites`.
pub const SITE_PROVIDER_TABLE: i64 = 11;
/// Provider dispatch site (cycle 70, W5): an in-family
/// indirect call site whose setup interval contributed to
/// the provider contract argc.  Second field is the call
/// RVA in the table owner module.
pub const SITE_PROVIDER_DISPATCH: i64 = 12;

/// (module_lower, export_key) -> sorted, deduplicated anchors.
/// Each anchor is `(module, rva)`; the site kind is implied
/// by which map holds it.  `export_slot` holds
/// `(module, ordinal)` instead of an RVA.
/// Per-site attributes for per-tag refinement (cycle 48,
/// design cycle 46 plan A).  Aligned with the sorted,
/// deduplicated `callsites` anchor list of the same key:
/// `site_attrs[key][i]` describes `callsites[key][i]`.
/// Duplicate callsite records for one anchor are merged by
/// summing counts (inference sums them too); conflicting
/// site argc values merge to `None`, which can only make
/// the reconciliation gate fail closed (empty record).
#[derive(Debug, Default, Clone)]
pub struct SiteAttr {
    pub argc: Option<i64>,
    pub nand: bool,
    /// (pos, kind_id, count); kind_id indexes
    /// `AnchorIndex::kind_names`.
    pub setup: Vec<(i64, u32, i64)>,
    pub outuse: Vec<(i64, u32, i64)>,
    /// (pos, event count)
    pub outflow: Vec<(i64, i64)>,
}

#[derive(Debug, Default)]
pub struct AnchorIndex {
    pub callsites: BTreeMap<(String, String), Vec<(String, i64)>>,
    pub owncode: BTreeMap<(String, String), (String, i64)>,
    pub export_slot: BTreeMap<(String, String), (String, i64)>,
    /// Forwarder target `(target_module, ordinal)` per
    /// forwarder export (kind 10; see SITE_FORWARDED_SLOT).
    pub forwarded: BTreeMap<(String, String), (String, i64)>,
    pub site_attrs: BTreeMap<(String, String), Vec<SiteAttr>>,
    pub kind_names: Vec<String>,
}

fn fs<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

pub fn build_index(analyses: &[Json]) -> AnchorIndex {
    build_index_with_pooling(analyses, true)
}

/// As `build_index`, with forwarder identity pooling of the
/// callsite anchors (cycle 110) optionally disabled.  Pooling
/// mirrors the inference-side site pooling
/// (`infer::forwarder_identity_classes`): a site importing
/// through a forwarder name is original evidence for every
/// declaration of the same implementation, so the pooled
/// evidence-tag counts reconcile against anchors under each
/// member.  The anchor itself (caller module + RVA) is
/// unchanged, so the same original evidence stays traceable
/// across identity copies and is never a second vote inside
/// one declaration.  Disabled when the twin source is masked
/// (LOSO), matching the inference pooling gate.
pub fn build_index_with_pooling(
    analyses: &[Json],
    pool_forwarder: bool,
) -> AnchorIndex {
    // Ordinal imports carry `Ordinal_N` as target key; resolve
    // to the export key exactly as inference does
    // (`infer::resolve_ordinal_key`), otherwise most call
    // sites (ordinal-imported coredll etc.) miss their entry.
    let mut by_dll_ord: BTreeMap<(String, i64), String> = BTreeMap::new();
    let mut by_dll_name_ord: BTreeMap<(String, String), i64> =
        BTreeMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(exports) = a.get("exports").and_then(|v| v.as_arr()) {
            for e in exports {
                if let (Some(key), Some(ord)) = (
                    fs(e, "key"),
                    e.get("ordinal").and_then(|v| v.as_i64()),
                ) {
                    by_dll_ord
                        .entry((module.clone(), ord))
                        .or_insert_with(|| key.to_string());
                    by_dll_name_ord
                        .entry((module.clone(), key.to_string()))
                        .or_insert(ord);
                }
            }
        }
    }
    let resolve = |dll_lower: &str, key: &str| -> String {
        if let Some(rest) = key.strip_prefix("Ordinal_") {
            if let Ok(ord) = rest.parse::<i64>() {
                if let Some(k) = by_dll_ord.get(&(dll_lower.to_string(), ord)) {
                    return k.clone();
                }
            }
        }
        key.to_string()
    };
    let mut call_sets: BTreeMap<(String, String), BTreeSet<(String, i64)>> =
        BTreeMap::new();
    let mut attr_map: BTreeMap<
        (String, String),
        BTreeMap<(String, i64), SiteAttr>,
    > = BTreeMap::new();
    let mut kind_ids: BTreeMap<String, u32> = BTreeMap::new();
    let mut index = AnchorIndex::default();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        if let Some(sites) = a.get("callsites").and_then(|v| v.as_arr()) {
            for cs in sites {
                let (Some(dll), Some(key), Some(rva)) = (
                    fs(cs, "target_dll"),
                    fs(cs, "target_key"),
                    cs.get("caller_rva").and_then(|v| v.as_i64()),
                ) else {
                    continue;
                };
                let dll_lower = dll.to_lowercase();
                let key = resolve(&dll_lower, key);
                call_sets
                    .entry((dll_lower.clone(), key.clone()))
                    .or_default()
                    .insert((module.clone(), rva));
                // Per-tag attributes (cycle 48): compact,
                // kind strings interned; no Json retention.
                let attr = attr_map
                    .entry((dll_lower, key))
                    .or_default()
                    .entry((module.clone(), rva))
                    .or_default();
                let site_argc = cs.get("argc").and_then(|v| v.as_i64());
                match (attr.argc, site_argc) {
                    (None, a) => attr.argc = a,
                    (Some(x), Some(y)) if x != y => attr.argc = None,
                    _ => {}
                }
                if crate::infer::is_nand_caller(&module) {
                    attr.nand = true;
                }
                for (field, slot) in
                    [("arg_setup", 0u8), ("arg_out_use", 1u8)]
                {
                    if let Some(m) = cs.get(field) {
                        for (pos_s, kinds) in m.fields() {
                            let Ok(pos) = pos_s.parse::<i64>() else {
                                continue;
                            };
                            for (kind, c) in kinds.fields() {
                                let kid = match kind_ids.get(kind) {
                                    Some(id) => *id,
                                    None => {
                                        let id = kind_ids.len() as u32;
                                        kind_ids.insert(kind.clone(), id);
                                        id
                                    }
                                };
                                let vec = if slot == 0 {
                                    &mut attr.setup
                                } else {
                                    &mut attr.outuse
                                };
                                let n = c.as_i64().unwrap_or(0);
                                if let Some(e) = vec.iter_mut().find(
                                    |(p, k, _)| *p == pos && *k == kid,
                                ) {
                                    e.2 += n;
                                } else {
                                    vec.push((pos, kid, n));
                                }
                            }
                        }
                    }
                }
                if let Some(flow) =
                    cs.get("arg_out_flow").and_then(|v| v.as_arr())
                {
                    for f in flow {
                        if let Some(pos) = f
                            .as_arr()
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_i64())
                        {
                            if let Some(e) = attr
                                .outflow
                                .iter_mut()
                                .find(|(p, _)| *p == pos)
                            {
                                e.1 += 1;
                            } else {
                                attr.outflow.push((pos, 1));
                            }
                        }
                    }
                }
            }
        }
        let owncode_keys: BTreeSet<&str> = a
            .get("owncode")
            .map(|oc| oc.fields().iter().map(|(k, _)| k.as_str()).collect())
            .unwrap_or_default();
        if let Some(exports) = a.get("exports").and_then(|v| v.as_arr()) {
            for e in exports {
                let Some(key) = fs(e, "key") else {
                    continue;
                };
                // Export-table slot (stage 2, demangle): the
                // name/forwarder string lives in the export
                // table; the ordinal slot re-identifies it
                // regardless of body/forwarder status.
                if let Some(ord) = e.get("ordinal").and_then(|v| v.as_i64()) {
                    index
                        .export_slot
                        .entry((module.to_lowercase(), key.to_string()))
                        .or_insert_with(|| (module.clone(), ord));
                }
                // Forwarder target slot (kind 10): parse the
                // export-table forwarder string
                // `<dll>.#<ordinal>` / `<dll>.<name>`.  The
                // name form resolves through the target
                // module's export table; unresolved targets
                // record nothing (fail closed).
                if let Some(Json::Str(fwd)) = e.get("forwarder") {
                    if let Some((dll, rest)) = fwd.split_once('.') {
                        let target_module =
                            format!("{}.dll", dll.to_lowercase());
                        let ordinal = rest
                            .strip_prefix('#')
                            .and_then(|n| n.parse::<i64>().ok())
                            .or_else(|| {
                                by_dll_name_ord
                                    .get(&(target_module.clone(),
                                           rest.to_string()))
                                    .copied()
                            });
                        if let Some(ord) = ordinal {
                            index
                                .forwarded
                                .entry((module.to_lowercase(),
                                        key.to_string()))
                                .or_insert_with(|| {
                                    (target_module, ord)
                                });
                        }
                    }
                }
                let Some(rva) = e.get("rva").and_then(|v| v.as_i64()) else {
                    continue;
                };
                // A forwarder has no body in this module; its
                // export slot is not the body evidence.
                let is_forwarder = matches!(
                    e.get("forwarder"),
                    Some(Json::Str(s)) if !s.is_empty()
                );
                if is_forwarder || !owncode_keys.contains(key) {
                    continue;
                }
                index
                    .owncode
                    .entry((module.to_lowercase(), key.to_string()))
                    .or_insert_with(|| (module.clone(), rva & !1));
            }
        }
    }
    if pool_forwarder {
        for class in crate::infer::forwarder_identity_classes(analyses) {
            let members: Vec<(String, String)> = class
                .into_iter()
                .map(|(m, k)| (m.to_lowercase(), k))
                .collect();
            let mut pooled_set: BTreeSet<(String, i64)> = BTreeSet::new();
            let mut pooled_attr: BTreeMap<(String, i64), SiteAttr> =
                BTreeMap::new();
            for member in &members {
                if let Some(set) = call_sets.get(member) {
                    pooled_set.extend(set.iter().cloned());
                }
                if let Some(am) = attr_map.get(member) {
                    for (site, attr) in am {
                        match pooled_attr.get_mut(site) {
                            None => {
                                pooled_attr.insert(site.clone(), attr.clone());
                            }
                            Some(existing) => {
                                // Same anchor under two members:
                                // merge like duplicate records of
                                // one site (counts sum, argc
                                // conflict fails closed).
                                match (existing.argc, attr.argc) {
                                    (None, a) => existing.argc = a,
                                    (Some(x), Some(y)) if x != y => {
                                        existing.argc = None
                                    }
                                    _ => {}
                                }
                                existing.nand |= attr.nand;
                                for (dst, src) in [
                                    (&mut existing.setup, &attr.setup),
                                    (&mut existing.outuse, &attr.outuse),
                                ] {
                                    for (p, k, c) in src {
                                        if let Some(e) = dst
                                            .iter_mut()
                                            .find(|(pp, kk, _)| {
                                                pp == p && kk == k
                                            })
                                        {
                                            e.2 += c;
                                        } else {
                                            dst.push((*p, *k, *c));
                                        }
                                    }
                                }
                                for (p, c) in &attr.outflow {
                                    if let Some(e) = existing
                                        .outflow
                                        .iter_mut()
                                        .find(|(pp, _)| pp == p)
                                    {
                                        e.1 += c;
                                    } else {
                                        existing.outflow.push((*p, *c));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if pooled_set.is_empty() {
                continue;
            }
            for member in members {
                call_sets.insert(member.clone(), pooled_set.clone());
                attr_map.insert(member, pooled_attr.clone());
            }
        }
    }
    crate::infer_run::rss_trace("anchor-index:main-loop-done");
    index.kind_names = {
        let mut v: Vec<(u32, String)> =
            kind_ids.into_iter().map(|(k, id)| (id, k)).collect();
        v.sort();
        v.into_iter().map(|(_, k)| k).collect()
    };
    for (k, set) in call_sets {
        let sites: Vec<(String, i64)> = set.into_iter().collect();
        if let Some(mut am) = attr_map.remove(&k) {
            // Move, not clone (cycle 103): the attr_map entry is
            // dead after conversion, so cloning every SiteAttr
            // only duplicated it at the peak.
            index.site_attrs.insert(
                k.clone(),
                sites
                    .iter()
                    .map(|site| am.remove(site).unwrap_or_default())
                    .collect(),
            );
        }
        index.callsites.insert(k, sites);
    }
    crate::infer_run::rss_trace("anchor-index:converted");
    index
}

/// Final-prototype parameter types, parsed the way the
/// original cycle-48 parameter counter parsed them (first
/// '(' to last ')', depth-0 commas) so mangled declarator
/// names keep working; `model::parse_prototype` rejects
/// those names and must not be used here (cycle 54: 62
/// tags on 18 mangled entries).  `None` for variadic or
/// unparseable prototypes: the gate then fails closed.
/// The declarator name is stripped from each parameter
/// so `infer::dword_count` sees the bare type.
fn prototype_param_types(entry: &Json) -> Option<Vec<String>> {
    let proto = fs(entry, "prototype")?;
    let open = proto.find('(')?;
    let close = proto.rfind(')')?;
    if close <= open {
        return None;
    }
    let inner = proto[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(Vec::new());
    }
    if inner.contains("...") {
        return None;
    }
    let mut params = Vec::new();
    let mut depth = 0i64;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                params.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(inner[start..].trim().to_string());
    Some(
        params
            .into_iter()
            .map(|param| {
                let mut parts: Vec<&str> =
                    param.split_whitespace().collect();
                if parts.len() >= 2 {
                    let last = parts[parts.len() - 1]
                        .trim_start_matches('*');
                    if !last.is_empty()
                        && last
                            .chars()
                            .next()
                            .map(|c| {
                                c.is_ascii_alphabetic() || c == '_'
                            })
                            .unwrap_or(false)
                        && last.chars().all(|c| {
                            c.is_ascii_alphanumeric() || c == '_'
                        })
                    {
                        parts.pop();
                    }
                }
                parts.join(" ")
            })
            .collect(),
    )
}

/// Register-slot argc of the final prototype, for
/// re-deriving the agreeing callsite set at attach time
/// (cycle 48; slot counting cycle 54).  The census tags
/// were generated against the infer-time argc, which
/// counts register slots: an 8-byte parameter
/// (LONGLONG/DOUBLE/...) folded from a register pair by
/// the width layer occupies two slots but one parameter,
/// so counting parameters made the agreeing set diverge
/// from the generation condition for wide-parameter
/// entries (cycle 54 mechanism M-wide).  Slot counting
/// reuses `infer::dword_count` (the same 8-byte type list
/// the width/generate layers use); no new type table.
fn prototype_argc(entry: &Json) -> Option<i64> {
    prototype_param_types(entry)
        .map(|types| crate::infer::dword_count(&types))
}

/// Candidate original slot positions for an arg tag at
/// parameter position `pos` (cycle 54).  The width layer
/// remaps evidence positions when it folds a register
/// pair into one 8-byte parameter: the high half merges
/// into the pair slot and later positions shift down by
/// one per fold below them.  A setup/outuse/outflow tag
/// recorded after that remap therefore names a parameter
/// position, while the census that produced it counted a
/// slot position.  The candidates are the slots the final
/// prototype's parameter `pos` occupies (both halves of a
/// wide parameter), or, past the parameter list, the
/// position shifted by the total fold count.  The direct
/// position is always tried first by the caller; these
/// are fallback candidates only, used when exactly one
/// reproduces the claimed count.
fn remap_candidate_positions(entry: &Json, pos: i64) -> Vec<i64> {
    let Some(types) = prototype_param_types(entry) else {
        return Vec::new();
    };
    if pos < 0 {
        return Vec::new();
    }
    let mut offset = 0i64;
    for (i, t) in types.iter().enumerate() {
        let width =
            crate::infer::dword_count(std::slice::from_ref(t));
        if i as i64 == pos {
            return (offset..offset + width).collect();
        }
        offset += width;
    }
    // Past the parameter list: slot numbering is the
    // parameter position plus one per folded pair.
    vec![pos + (offset - types.len() as i64)]
}

/// Parse `arg{pos}:{family}-{kind}-{n}` / `arg{pos}:outflow-{n}`.
fn parse_arg_tag(tag: &str) -> Option<(i64, &str, Option<&str>, i64)> {
    let rest = tag.strip_prefix("arg")?;
    let (pos_s, rest) = rest.split_once(':')?;
    let pos: i64 = pos_s.parse().ok()?;
    for fam in ["setup-", "outuse-"] {
        if let Some(tail) = rest.strip_prefix(fam) {
            let (kind, n_s) = tail.rsplit_once('-')?;
            return Some((
                pos,
                &fam[..fam.len() - 1],
                Some(kind),
                n_s.parse().ok()?,
            ));
        }
    }
    if let Some(n_s) = rest.strip_prefix("outflow-") {
        return Some((pos, "outflow", None, n_s.parse().ok()?));
    }
    None
}

/// Per-tag contributing-site records (cycle 48, cycle-46
/// plan A).  For each in-scope aggregate tag, recompute
/// the contributing subset from site attributes and record
/// `[[callsites_index, multiplicity], ...]` ONLY when the
/// recomputed total equals the tag's recorded count;
/// otherwise an empty array (propagated tag, post-hoc argc
/// change, missing anchor: never a false anchor).
/// Reconciliation equality is aggregate reproduction, not
/// proof of set identity (cycle 46 limitation, by design).
///
/// Unmatched tags also get a diagnostic record (cycle 54):
/// claimed n, the recomputed total under the final
/// prototype, and `totals_by_register[k]` = the total had
/// the agreeing condition used register part k (k = 0..4;
/// null for the argc-independent callsites/retval census).
/// This separates the mismatch mechanisms (forwarder clone,
/// variadic conversion, post-hoc argc correction) from
/// aggregate data alone: a tag generated under a different
/// register part reproduces its claimed n at that k.
/// Generation-time provenance hits (cycle 239, AI6): when the
/// entry carries a `sig_tag_provenance` record for this tag
/// (written at tag generation time in infer, record-only), map
/// its contributing sites to anchor indices.  Fail closed:
/// returns None unless every recorded site exists in the
/// anchor list and the multiplicities sum exactly to the
/// tag's claimed count, in which case the caller falls back
/// to the re-derivation path below.  This records the exact
/// generating set; it is lineage of the same original
/// evidence, not an independent vote.
fn provenance_hits(
    entry: &Json,
    tag: &str,
    claimed: i64,
    call_sites: &[(String, i64)],
) -> Option<Vec<(i64, i64)>> {
    if claimed <= 0 {
        return None;
    }
    let prov = entry.get("sig_tag_provenance")?;
    let rec = prov
        .fields()
        .iter()
        .find(|(k, _)| k.to_lowercase() == tag)
        .map(|(_, v)| v)?;
    let sites = rec.get("sites")?.as_arr()?;
    let mut hits: BTreeMap<i64, i64> = BTreeMap::new();
    let mut total = 0i64;
    for site in sites {
        let parts = site.as_arr()?;
        let module = parts.first()?.as_str()?;
        let rva = parts.get(1)?.as_i64()?;
        let mult = parts.get(2)?.as_i64()?;
        if mult <= 0 {
            return None;
        }
        let idx = call_sites
            .iter()
            .position(|(m, r)| m == module && *r == rva)?;
        *hits.entry(idx as i64).or_insert(0) += mult;
        total += mult;
    }
    if total != claimed || hits.is_empty() {
        return None;
    }
    Some(hits.into_iter().collect())
}

/// External-site provenance record (cycle 242, AJ2/P92):
/// the donor-side reference for an unmatched tag whose
/// generation-time provenance sites are not all in the
/// receiver's callsite set.  Fail closed: returns None
/// unless (a) the recorded multiplicities sum exactly to
/// the claimed count (> 0), (b) at least one recorded
/// site is absent from the receiver's call sites (the
/// all-local case is the `per_tag` path above), and
/// (c) every recorded site exists in the anchor index's
/// callsite universe (`global_sites`, built from the same
/// analyses the index came from, so a masked source yields
/// no record).  Condition (c) excludes fabricated or stale
/// references; it does not require the site's target to be
/// a declaration in the results population (cycle-242
/// diagnosis: the residual sites all target index keys
/// outside that population).  Record-only lineage of the
/// same original evidence, never an independent vote.
fn provenance_external(
    entry: &Json,
    tag: &str,
    claimed: i64,
    call_sites: &[(String, i64)],
    global_sites: &BTreeSet<(&str, i64)>,
) -> Option<Vec<(String, i64, i64)>> {
    if claimed <= 0 {
        return None;
    }
    let prov = entry.get("sig_tag_provenance")?;
    let rec = prov
        .fields()
        .iter()
        .find(|(k, _)| k.to_lowercase() == tag)
        .map(|(_, v)| v)?;
    let sites = rec.get("sites")?.as_arr()?;
    let mut merged: BTreeMap<(String, i64), i64> = BTreeMap::new();
    let mut total = 0i64;
    for site in sites {
        let parts = site.as_arr()?;
        let module = parts.first()?.as_str()?;
        let rva = parts.get(1)?.as_i64()?;
        let mult = parts.get(2)?.as_i64()?;
        if mult <= 0 || !global_sites.contains(&(module, rva)) {
            return None;
        }
        *merged.entry((module.to_string(), rva)).or_insert(0) += mult;
        total += mult;
    }
    if total != claimed || merged.is_empty() {
        return None;
    }
    if merged
        .keys()
        .all(|site| call_sites.iter().any(|local| local == site))
    {
        return None;
    }
    Some(
        merged
            .into_iter()
            .map(|((module, rva), mult)| (module, rva, mult))
            .collect(),
    )
}

/// Claimed count of a per-tag in-scope tag, if it has one.
fn tag_claimed(tag: &str) -> Option<i64> {
    if let Some((_, _, _, n)) = parse_arg_tag(tag) {
        return Some(n);
    }
    tag.strip_prefix("nand:callsites:")
        .and_then(|t| t.strip_suffix("-agree"))
        .and_then(|t| t.parse::<i64>().ok())
}

/// Returns (per_tag, per_tag_unmatched, per_tag_external,
/// matched, unmatched).  `global_sites` is the anchor
/// index's callsite universe, used only to validate
/// external-site provenance records (cycle 242).
fn per_tag_records(
    entry: &Json,
    tags: &[String],
    attrs: &[SiteAttr],
    kind_names: &[String],
    call_sites: &[(String, i64)],
    global_sites: &BTreeSet<(&str, i64)>,
) -> (Json, Json, Json, usize, usize) {
    let argc = prototype_argc(entry);
    let agreeing: Vec<bool> = attrs
        .iter()
        .map(|a| {
            argc.is_some()
                && a.argc.is_some()
                && crate::infer::callsite_register_agrees(a.argc, argc)
        })
        .collect();
    let mut out: Vec<(String, Json)> = Vec::new();
    let mut diag: Vec<(String, Json)> = Vec::new();
    let mut external: Vec<(String, Json)> = Vec::new();
    let (mut matched, mut unmatched) = (0usize, 0usize);
    for tag in tags {
        // Generation-time provenance first (cycle 239): the
        // exact generating set, when recorded and fully
        // mappable.  Otherwise fall through to re-derivation.
        if let Some(hits) = tag_claimed(tag).and_then(|n| {
            provenance_hits(entry, tag, n, call_sites)
        }) {
            matched += 1;
            out.push((
                tag.clone(),
                Json::Arr(
                    hits.into_iter()
                        .map(|(i, c)| {
                            Json::Arr(vec![Json::int(i), Json::int(c)])
                        })
                        .collect(),
                ),
            ));
            continue;
        }
        // (contributing (index, multiplicity), total, wanted,
        //  totals_by_register for the unmatched diagnostic)
        let computed: Option<(
            Vec<(i64, i64)>,
            i64,
            i64,
            Option<[i64; 5]>,
        )> =
            if let Some((pos, fam, kind, n)) = parse_arg_tag(tag) {
                let mut hits = Vec::new();
                let mut total = 0i64;
                let mut by_register = [0i64; 5];
                for (i, a) in attrs.iter().enumerate() {
                    let c = match fam {
                        "setup" | "outuse" => {
                            let vec = if fam == "setup" {
                                &a.setup
                            } else {
                                &a.outuse
                            };
                            vec.iter()
                                .filter(|(p, k, _)| {
                                    *p == pos
                                        && kind_names
                                            .get(*k as usize)
                                            .map(|s| s.as_str())
                                            == kind
                                })
                                .map(|(_, _, c)| *c)
                                .sum::<i64>()
                        }
                        _ => a
                            .outflow
                            .iter()
                            .filter(|(p, _)| *p == pos)
                            .map(|(_, c)| *c)
                            .sum::<i64>(),
                    };
                    if let Some(reg) =
                        crate::infer::register_part(a.argc)
                    {
                        by_register[reg.min(4) as usize] += c;
                    }
                    if agreeing[i] && c > 0 {
                        hits.push((i as i64, c));
                        total += c;
                    }
                }
                if total != n {
                    // Width-remap fallback (cycle 54): the
                    // tag position may be parameter
                    // numbering after the width layer folded
                    // a register pair.  Record the
                    // contributing set only when exactly one
                    // candidate slot position reproduces the
                    // claimed count; ambiguity fails closed.
                    let mut reproducing: Vec<Vec<(i64, i64)>> =
                        Vec::new();
                    for cand in
                        remap_candidate_positions(entry, pos)
                    {
                        if cand == pos {
                            continue;
                        }
                        let mut cand_hits = Vec::new();
                        let mut cand_total = 0i64;
                        for (i, a) in attrs.iter().enumerate() {
                            if !agreeing[i] {
                                continue;
                            }
                            let c = match fam {
                                "setup" | "outuse" => {
                                    let vec = if fam == "setup" {
                                        &a.setup
                                    } else {
                                        &a.outuse
                                    };
                                    vec.iter()
                                        .filter(|(p, k, _)| {
                                            *p == cand
                                                && kind_names
                                                    .get(*k as usize)
                                                    .map(|s| s.as_str())
                                                    == kind
                                        })
                                        .map(|(_, _, c)| *c)
                                        .sum::<i64>()
                                }
                                _ => a
                                    .outflow
                                    .iter()
                                    .filter(|(p, _)| *p == cand)
                                    .map(|(_, c)| *c)
                                    .sum::<i64>(),
                            };
                            if c > 0 {
                                cand_hits.push((i as i64, c));
                                cand_total += c;
                            }
                        }
                        if cand_total == n && n > 0 {
                            reproducing.push(cand_hits);
                        }
                    }
                    if reproducing.len() == 1 {
                        hits = reproducing.pop().unwrap();
                        total = n;
                    }
                }
                Some((hits, total, n, Some(by_register)))
            } else if let Some(n) = tag
                .strip_prefix("callsites:")
                .and_then(|t| t.strip_suffix("-agree"))
                .and_then(|t| t.parse::<i64>().ok())
            {
                let hits: Vec<(i64, i64)> = attrs
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| a.argc.is_some())
                    .map(|(i, _)| (i as i64, 1))
                    .collect();
                let total = hits.len() as i64;
                Some((hits, total, n, None))
            } else if let Some(n) = tag
                .strip_prefix("retval:sites-")
                .and_then(|t| t.parse::<i64>().ok())
            {
                let hits: Vec<(i64, i64)> =
                    (0..attrs.len() as i64).map(|i| (i, 1)).collect();
                let total = hits.len() as i64;
                Some((hits, total, n, None))
            } else if let Some(n) = tag
                .strip_prefix("nand:callsites:")
                .and_then(|t| t.strip_suffix("-agree"))
                .and_then(|t| t.parse::<i64>().ok())
            {
                let hits: Vec<(i64, i64)> = attrs
                    .iter()
                    .enumerate()
                    .filter(|(i, a)| agreeing[*i] && a.nand)
                    .map(|(i, _)| (i as i64, 1))
                    .collect();
                let total = hits.len() as i64;
                let mut by_register = [0i64; 5];
                for a in attrs.iter().filter(|a| a.nand) {
                    if let Some(reg) =
                        crate::infer::register_part(a.argc)
                    {
                        by_register[reg.min(4) as usize] += 1;
                    }
                }
                Some((hits, total, n, Some(by_register)))
            } else {
                None
            };
        if let Some((hits, total, wanted, by_register)) = computed {
            if total == wanted && wanted > 0 {
                matched += 1;
                out.push((
                    tag.clone(),
                    Json::Arr(
                        hits.into_iter()
                            .map(|(i, c)| {
                                Json::Arr(vec![Json::int(i), Json::int(c)])
                            })
                            .collect(),
                    ),
                ));
            } else {
                unmatched += 1;
                out.push((tag.clone(), Json::Arr(Vec::new())));
                // External-site provenance (cycle 242): the
                // receiver stays unmatched in `per_tag`; the
                // donor-side reference is recorded in
                // parallel only under the fail-closed
                // conditions of `provenance_external`.
                if let Some(sites) = tag_claimed(tag).and_then(|n| {
                    provenance_external(
                        entry,
                        tag,
                        n,
                        call_sites,
                        global_sites,
                    )
                }) {
                    external.push((
                        tag.clone(),
                        Json::Arr(
                            sites
                                .into_iter()
                                .map(|(module, rva, mult)| {
                                    Json::Arr(vec![
                                        Json::str(&module),
                                        Json::int(rva),
                                        Json::int(mult),
                                    ])
                                })
                                .collect(),
                        ),
                    ));
                }
                diag.push((
                    tag.clone(),
                    Json::Obj(vec![
                        ("claimed".to_string(), Json::int(wanted)),
                        ("recomputed".to_string(), Json::int(total)),
                        (
                            "totals_by_register".to_string(),
                            match by_register {
                                Some(t) => Json::Arr(
                                    t.iter()
                                        .map(|v| Json::int(*v))
                                        .collect(),
                                ),
                                None => Json::Null,
                            },
                        ),
                        (
                            "anchors".to_string(),
                            Json::int(attrs.len() as i64),
                        ),
                    ]),
                ));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    diag.sort_by(|a, b| a.0.cmp(&b.0));
    diag.dedup_by(|a, b| a.0 == b.0);
    external.sort_by(|a, b| a.0.cmp(&b.0));
    external.dedup_by(|a, b| a.0 == b.0);
    (
        Json::Obj(out),
        Json::Obj(diag),
        Json::Obj(external),
        matched,
        unmatched,
    )
}

fn anchor_json(module: &str, rva: i64, kind: i64) -> Json {
    Json::Arr(vec![Json::str(module), Json::int(rva), Json::int(kind)])
}

/// Stream-contract-shaped tags whose original evidence is
/// family co-occurrence (kind 9).  Final-witness stream
/// rules are derived and excluded even though their tag
/// names contain "stream-family".
fn has_stream_contract_tag(tags: &[String]) -> bool {
    tags.iter().any(|t| {
        !t.starts_with("layers:final-witness")
            && (t.contains("stream-contract")
                || t.contains("stream-family")
                || t.contains("family-contract-gate")
                || t.contains("contract-position")
                || t.contains("contract-scalar-out"))
    })
}

/// Attach `sig_anchors` to every results entry.  All family
/// keys are always present; an empty array states explicitly
/// that the family has no anchor for this entry (no tag of
/// that family, a propagated tag with no body/slot, or a
/// family that is unanchored by design: final_witness).
/// Stage-2/3 families are gated on the entry's own evidence
/// tags so an anchor never claims a family contributed when
/// it did not.  Contract sites recorded in the parallel
/// `sig_contract_sites` field by the trap/dynreg layers
/// (stage 3) are moved into `sig_anchors.contract` here
/// and the parallel field is removed, so inference.json
/// carries exactly one provenance record per entry.
/// Returns `(entries_with_any_anchor, total_anchor_records)`.
pub fn attach(results: &mut Json, index: &AnchorIndex) -> (usize, usize) {
    // Stream-family co-occurrence sets (stage 3, kind 9):
    // (module_lower, prefix) -> sorted export slots of the
    // family's verb exports in that module.  Computed from
    // the same export-name set the stream rules read; the
    // ordinal comes from the anchor index.  A family member
    // with no recorded ordinal contributes no slot.
    let mut stream_families: BTreeMap<
        (String, String),
        BTreeSet<(String, i64)>,
    > = BTreeMap::new();
    for (module, mod_out) in results.fields() {
        let module_lower = module.to_lowercase();
        for (key, _entry) in mod_out.fields() {
            let Some(verb) = crate::infer::stream_entry_verb(key)
            else {
                continue;
            };
            let prefix =
                crate::infer::stream_driver_family_prefix(key, verb);
            if let Some(slot) =
                index.export_slot.get(&(module_lower.clone(), key.clone()))
            {
                stream_families
                    .entry((module_lower.clone(), prefix))
                    .or_default()
                    .insert(slot.clone());
            }
        }
    }
    // Callsite universe of the anchor index (cycle 242):
    // borrowed references, used only to validate
    // external-site provenance records fail-closed.
    let global_sites: BTreeSet<(&str, i64)> = index
        .callsites
        .values()
        .flat_map(|sites| sites.iter().map(|(m, rva)| (m.as_str(), *rva)))
        .collect();
    let mut entries_with = 0usize;
    let mut records = 0usize;
    for (module, mod_out) in results.fields_mut() {
        let module_lower = module.to_lowercase();
        for (key, entry) in mod_out.fields_mut() {
            let lookup = (module_lower.clone(), key.clone());
            let tags: Vec<String> = entry
                .get("sig_evidence")
                .and_then(|v| v.as_arr())
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t.as_str().map(|s| s.to_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let has = |needle: &str| tags.iter().any(|t| t.contains(needle));
            let calls: Vec<Json> = index
                .callsites
                .get(&lookup)
                .map(|sites| {
                    sites
                        .iter()
                        .map(|(m, rva)| anchor_json(m, *rva, SITE_CALL))
                        .collect()
                })
                .unwrap_or_default();
            let body = index.owncode.get(&lookup);
            let own: Vec<Json> = body
                .map(|(m, rva)| vec![anchor_json(m, *rva, SITE_BODY)])
                .unwrap_or_default();
            // Stage 2: analyzer families anchor to the same
            // body site (same module/rva, different kind).
            let analyzer = |needle: &str, kind: i64| -> Vec<Json> {
                if has(needle) {
                    body.map(|(m, rva)| vec![anchor_json(m, *rva, kind)])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            };
            let retdec = analyzer("retdec", SITE_RETDEC);
            let ghidra = analyzer("ghidra", SITE_GHIDRA);
            let pseudo = analyzer("pseudo", SITE_PSEUDO);
            let demangle: Vec<Json> =
                if has("demangle") || has("mangled") {
                    index
                        .export_slot
                        .get(&lookup)
                        .map(|(m, ord)| {
                            vec![anchor_json(m, *ord, SITE_EXPORT_SLOT)]
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
            // Stage 3 contract anchors: recorded table
            // sites (kind 7/8) plus stream-family slots
            // (kind 9, gated on the entry's own stream
            // tags).  Deduplicated and sorted.
            let mut contract_set: BTreeSet<(String, i64, i64)> =
                BTreeSet::new();
            if let Some(sites) = entry
                .get("sig_contract_sites")
                .and_then(|v| v.as_arr())
            {
                for site in sites {
                    if let Some(parts) = site.as_arr() {
                        if let (Some(m), Some(rva), Some(kind)) = (
                            parts.first().and_then(|v| v.as_str()),
                            parts.get(1).and_then(|v| v.as_i64()),
                            parts.get(2).and_then(|v| v.as_i64()),
                        ) {
                            contract_set
                                .insert((m.to_string(), rva, kind));
                        }
                    }
                }
            }
            if has_stream_contract_tag(&tags) {
                if let Some(verb) = crate::infer::stream_entry_verb(key)
                {
                    let prefix =
                        crate::infer::stream_driver_family_prefix(
                            key, verb,
                        );
                    if let Some(slots) = stream_families
                        .get(&(module_lower.clone(), prefix))
                    {
                        for (m, ord) in slots {
                            contract_set.insert((
                                m.clone(),
                                *ord,
                                SITE_STREAM_FAMILY_SLOT,
                            ));
                        }
                    }
                }
            }
            let contract: Vec<Json> = contract_set
                .iter()
                .map(|(m, rva, kind)| anchor_json(m, *rva, *kind))
                .collect();
            // Forwarder attribution target (kind 10): a
            // derived reference to the donor entry whose
            // anchors hold the original evidence.  Not an
            // original-evidence class (see module docs).
            let forwarded: Vec<Json> = index
                .forwarded
                .get(&lookup)
                .map(|(m, ord)| {
                    vec![anchor_json(m, *ord, SITE_FORWARDED_SLOT)]
                })
                .unwrap_or_default();
            if !calls.is_empty()
                || !own.is_empty()
                || !retdec.is_empty()
                || !ghidra.is_empty()
                || !pseudo.is_empty()
                || !demangle.is_empty()
                || !contract.is_empty()
                || !forwarded.is_empty()
            {
                entries_with += 1;
            }
            records += calls.len()
                + own.len()
                + retdec.len()
                + ghidra.len()
                + pseudo.len()
                + demangle.len()
                + contract.len()
                + forwarded.len();
            let empty_attrs: &[SiteAttr] = &[];
            let attrs = index
                .site_attrs
                .get(&lookup)
                .map(|v| v.as_slice())
                .unwrap_or(empty_attrs);
            let empty_sites: &[(String, i64)] = &[];
            let call_sites = index
                .callsites
                .get(&lookup)
                .map(|v| v.as_slice())
                .unwrap_or(empty_sites);
            let (
                per_tag,
                per_tag_unmatched,
                per_tag_external,
                _pt_match,
                _pt_unmatch,
            ) = per_tag_records(
                entry,
                &tags,
                attrs,
                &index.kind_names,
                call_sites,
                &global_sites,
            );
            entry.set(
                "sig_anchors",
                Json::Obj(vec![
                    ("per_tag".to_string(), per_tag),
                    (
                        "per_tag_unmatched".to_string(),
                        per_tag_unmatched,
                    ),
                    (
                        "per_tag_external".to_string(),
                        per_tag_external,
                    ),
                    ("callsites".to_string(), Json::Arr(calls)),
                    ("owncode".to_string(), Json::Arr(own)),
                    ("retdec".to_string(), Json::Arr(retdec)),
                    ("ghidra".to_string(), Json::Arr(ghidra)),
                    ("pseudo".to_string(), Json::Arr(pseudo)),
                    ("demangle".to_string(), Json::Arr(demangle)),
                    ("contract".to_string(), Json::Arr(contract)),
                    ("forwarded".to_string(), Json::Arr(forwarded)),
                    // Unanchored by design (see module docs):
                    // final-witness is derived.
                    ("final_witness".to_string(), Json::Arr(Vec::new())),
                ]),
            );
            // The parallel recording field has been moved
            // into sig_anchors.contract; remove it so the
            // shipped inference carries one record only.
            if let Json::Obj(fields) = entry {
                fields.retain(|(k, _)| k != "sig_contract_sites");
            }
        }
    }
    (entries_with, records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Json;

    fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn index_and_attach() {
        let analyses = vec![
            obj(vec![
                ("module", Json::str("caller.dll")),
                (
                    "callsites",
                    Json::Arr(vec![
                        obj(vec![
                            ("target_dll", Json::str("Target.DLL")),
                            ("target_key", Json::str("Foo")),
                            ("caller_rva", Json::int(0x1200)),
                        ]),
                        // duplicate site: deduplicated
                        obj(vec![
                            ("target_dll", Json::str("target.dll")),
                            ("target_key", Json::str("Foo")),
                            ("caller_rva", Json::int(0x1200)),
                        ]),
                        obj(vec![
                            ("target_dll", Json::str("target.dll")),
                            ("target_key", Json::str("Foo")),
                            ("caller_rva", Json::int(0x900)),
                        ]),
                        // ordinal import resolves to Foo (ordinal 7)
                        obj(vec![
                            ("target_dll", Json::str("target.dll")),
                            ("target_key", Json::str("Ordinal_7")),
                            ("caller_rva", Json::int(0x800)),
                        ]),
                    ]),
                ),
                ("exports", Json::Arr(vec![])),
                ("owncode", obj(vec![])),
            ]),
            obj(vec![
                ("module", Json::str("target.dll")),
                ("callsites", Json::Arr(vec![])),
                (
                    "exports",
                    Json::Arr(vec![
                        obj(vec![
                            ("key", Json::str("Foo")),
                            ("ordinal", Json::int(7)),
                            ("rva", Json::int(0x2001)),
                            ("forwarder", Json::Null),
                        ]),
                        obj(vec![
                            ("key", Json::str("Fwd")),
                            ("rva", Json::int(0x3000)),
                            ("forwarder", Json::str("other.Bar")),
                        ]),
                    ]),
                ),
                (
                    "owncode",
                    obj(vec![
                        ("Foo", obj(vec![])),
                        ("Fwd", obj(vec![])),
                    ]),
                ),
            ]),
        ];
        let index = build_index(&analyses);
        let mut results = obj(vec![(
            "target.dll",
            obj(vec![
                (
                    "Foo",
                    obj(vec![
                        ("prototype", Json::str("DWORD Foo(void);")),
                        (
                            "sig_evidence",
                            Json::Arr(vec![
                                Json::str("layers:retdec-analyzer:agree"),
                                Json::str("round25:cxx-demangle:agree"),
                                Json::str("psl-info-argc:1"),
                            ]),
                        ),
                    ]),
                ),
                // propagated retdec tag, no body: stays empty
                (
                    "Fwd",
                    obj(vec![(
                        "sig_evidence",
                        Json::Arr(vec![Json::str(
                            "layers:retdec-analyzer:agree",
                        )]),
                    )]),
                ),
            ]),
        )]);
        let (entries, records) = attach(&mut results, &index);
        assert_eq!(entries, 1);
        // callsites 3 + owncode 1 + retdec 1 + demangle 1
        assert_eq!(records, 6);
        let foo = results
            .get("target.dll")
            .and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors"))
            .unwrap();
        let calls = foo.get("callsites").unwrap().as_arr().unwrap();
        assert_eq!(calls.len(), 3);
        // sorted by (module, rva): ordinal site 0x800 first
        assert_eq!(calls[0].as_arr().unwrap()[1].as_i64(), Some(0x800));
        let own = foo.get("owncode").unwrap().as_arr().unwrap();
        assert_eq!(own.len(), 1);
        // thumb bit cleared
        assert_eq!(own[0].as_arr().unwrap()[1].as_i64(), Some(0x2000));
        assert_eq!(own[0].as_arr().unwrap()[2].as_i64(), Some(SITE_BODY));
        // stage 2: retdec anchors to the same body site,
        // same (module, rva), kind SITE_RETDEC
        let retdec = foo.get("retdec").unwrap().as_arr().unwrap();
        assert_eq!(retdec.len(), 1);
        assert_eq!(retdec[0].as_arr().unwrap()[1].as_i64(), Some(0x2000));
        assert_eq!(
            retdec[0].as_arr().unwrap()[2].as_i64(),
            Some(SITE_RETDEC)
        );
        // demangle anchors to the export ordinal slot (7),
        // not an RVA
        let demangle = foo.get("demangle").unwrap().as_arr().unwrap();
        assert_eq!(demangle.len(), 1);
        assert_eq!(demangle[0].as_arr().unwrap()[1].as_i64(), Some(7));
        assert_eq!(
            demangle[0].as_arr().unwrap()[2].as_i64(),
            Some(SITE_EXPORT_SLOT)
        );
        // no ghidra/pseudo tag: empty; contract empty here
        // because no table site was recorded for this entry
        // (a psl-info tag alone never invents a site);
        // final_witness empty by design
        assert!(foo.get("ghidra").unwrap().as_arr().unwrap().is_empty());
        assert!(foo.get("pseudo").unwrap().as_arr().unwrap().is_empty());
        assert!(foo.get("contract").unwrap().as_arr().unwrap().is_empty());
        assert!(foo
            .get("final_witness")
            .unwrap()
            .as_arr()
            .unwrap()
            .is_empty());
        // forwarder: explicit empty anchors, no body anchor,
        // propagated retdec tag does not invent one
        let fwd = results
            .get("target.dll")
            .and_then(|m| m.get("Fwd"))
            .and_then(|e| e.get("sig_anchors"))
            .unwrap();
        assert!(fwd.get("owncode").unwrap().as_arr().unwrap().is_empty());
        assert!(fwd.get("retdec").unwrap().as_arr().unwrap().is_empty());
    }

    #[test]
    fn stage3_contract_sites() {
        // drv.dll stream family BKL_* (ordinals 1..3) plus a
        // descriptor-read entry carrying a recorded site.
        let analyses = vec![obj(vec![
            ("module", Json::str("drv.dll")),
            ("callsites", Json::Arr(vec![])),
            (
                "exports",
                Json::Arr(vec![
                    obj(vec![
                        ("key", Json::str("BKL_Init")),
                        ("ordinal", Json::int(1)),
                        ("rva", Json::int(0x1000)),
                    ]),
                    obj(vec![
                        ("key", Json::str("BKL_Open")),
                        ("ordinal", Json::int(2)),
                        ("rva", Json::int(0x1100)),
                    ]),
                    obj(vec![
                        ("key", Json::str("BKL_Close")),
                        ("ordinal", Json::int(3)),
                        ("rva", Json::int(0x1200)),
                    ]),
                    obj(vec![
                        ("key", Json::str("Foo")),
                        ("ordinal", Json::int(4)),
                        ("rva", Json::int(0x1300)),
                    ]),
                ]),
            ),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let mut results = obj(vec![(
            "drv.dll",
            obj(vec![
                (
                    "BKL_Init",
                    obj(vec![(
                        "sig_evidence",
                        Json::Arr(vec![Json::str(
                            "v5:source:stream-contract",
                        )]),
                    )]),
                ),
                (
                    "Foo",
                    obj(vec![
                        (
                            "sig_evidence",
                            Json::Arr(vec![
                                Json::str("psl-info-argc:2"),
                                Json::str("arg0:psl-marshal-in-lpcwstr"),
                            ]),
                        ),
                        (
                            "sig_contract_sites",
                            Json::Arr(vec![
                                Json::Arr(vec![
                                    Json::str("nk.exe"),
                                    Json::int(0x4000),
                                    Json::int(SITE_DESCRIPTOR_INFO),
                                ]),
                                // duplicate: deduplicated
                                Json::Arr(vec![
                                    Json::str("nk.exe"),
                                    Json::int(0x4000),
                                    Json::int(SITE_DESCRIPTOR_INFO),
                                ]),
                            ]),
                        ),
                    ]),
                ),
                (
                    "BKL_Close",
                    obj(vec![(
                        "sig_evidence",
                        Json::Arr(vec![]),
                    )]),
                ),
                // derived stream tag: no kind-9 anchor
                (
                    "BKL_Open",
                    obj(vec![(
                        "sig_evidence",
                        Json::Arr(vec![Json::str(
                            "layers:final-witness:stream-family-corroboration",
                        )]),
                    )]),
                ),
            ]),
        )]);
        let (_entries, _records) = attach(&mut results, &index);
        let get = |key: &str| {
            results
                .get("drv.dll")
                .and_then(|m| m.get(key))
                .unwrap()
                .clone()
        };
        // stream entry: family slots 1,2,3 at kind 9
        let init = get("BKL_Init");
        let contract = init
            .get("sig_anchors")
            .and_then(|a| a.get("contract"))
            .unwrap()
            .as_arr()
            .unwrap()
            .to_vec();
        assert_eq!(contract.len(), 3);
        assert!(contract.iter().all(|a| {
            a.as_arr().unwrap()[2].as_i64()
                == Some(SITE_STREAM_FAMILY_SLOT)
        }));
        // recorded descriptor site moved, deduped, field gone
        let foo = get("Foo");
        assert!(foo.get("sig_contract_sites").is_none());
        let contract = foo
            .get("sig_anchors")
            .and_then(|a| a.get("contract"))
            .unwrap()
            .as_arr()
            .unwrap()
            .to_vec();
        assert_eq!(contract.len(), 1);
        assert_eq!(
            contract[0].as_arr().unwrap()[0].as_str(),
            Some("nk.exe")
        );
        assert_eq!(
            contract[0].as_arr().unwrap()[1].as_i64(),
            Some(0x4000)
        );
        assert_eq!(
            contract[0].as_arr().unwrap()[2].as_i64(),
            Some(SITE_DESCRIPTOR_INFO)
        );
        // derived final-witness stream tag: empty contract
        let open = get("BKL_Open");
        assert!(open
            .get("sig_anchors")
            .and_then(|a| a.get("contract"))
            .unwrap()
            .as_arr()
            .unwrap()
            .is_empty());
    }
    #[test]
    fn per_tag_reconciliation_gate() {
        // Two agreeing sites (argc 1) + one disagreeing (argc 2).
        let site = |rva: i64, argc: i64, setup: i64| {
            obj(vec![
                ("target_dll", Json::str("t.dll")),
                ("target_key", Json::str("Foo")),
                ("caller_rva", Json::int(rva)),
                ("argc", Json::int(argc)),
                ("arg_setup", obj(vec![("0", obj(vec![("stack-addr", Json::int(setup))]))])),
                ("arg_out_use", obj(vec![])),
                ("arg_out_flow", Json::Arr(vec![])),
            ])
        };
        let analyses = vec![obj(vec![
            ("module", Json::str("c.dll")),
            ("callsites", Json::Arr(vec![site(0x100,1,1), site(0x200,1,1), site(0x300,2,5)])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let mut results = obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
            ("prototype", Json::str("DWORD Foo(LPVOID a);")),
            ("sig_evidence", Json::Arr(vec![
                Json::str("arg0:setup-stack-addr-2"),   // matches agreeing subset
                Json::str("arg0:setup-stack-addr-7"),   // propagated/wrong: empty
                Json::str("callsites:3-agree"),
                Json::str("retval:sites-3"),
                Json::str("arg0:flow-inflow-1-2"),      // out of scope: absent
            ])),
        ]))]))]);
        attach(&mut results, &index);
        let pt = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).and_then(|a| a.get("per_tag")).unwrap().clone();
        let hit = pt.get("arg0:setup-stack-addr-2").unwrap().as_arr().unwrap();
        assert_eq!(hit.len(), 2);
        assert!(pt.get("arg0:setup-stack-addr-7").unwrap().as_arr().unwrap().is_empty());
        assert_eq!(pt.get("callsites:3-agree").unwrap().as_arr().unwrap().len(), 3);
        assert_eq!(pt.get("retval:sites-3").unwrap().as_arr().unwrap().len(), 3);
        assert!(pt.get("arg0:flow-inflow-1-2").is_none());
        // LOSO: no callsites in analyses -> attrs empty -> all empty
        let empty_index = build_index(&[]);
        let mut r2 = results.clone();
        attach(&mut r2, &empty_index);
        let pt2 = r2.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).and_then(|a| a.get("per_tag")).unwrap().clone();
        assert!(pt2.fields().iter().all(|(_, v)| v.as_arr().unwrap().is_empty()));
    }

    #[test]
    fn per_tag_wide_slot_argc_and_unmatched_diagnostic() {
        // Sites generated under register argc 4; the final
        // prototype folds the first pair into one LONGLONG
        // parameter (3 parameters, 4 slots).  Slot counting
        // (cycle 54) must reconcile the setup tag; parameter
        // counting made it mismatch.  A second entry whose
        // argc was corrected after generation (final 1 slot,
        // generated at register part 2) stays unmatched, and
        // its diagnostic totals reproduce the claimed n at
        // k = 2 only.
        let site = |rva: i64, argc: i64, setup: i64| {
            obj(vec![
                ("target_dll", Json::str("t.dll")),
                ("target_key", Json::str("Foo")),
                ("caller_rva", Json::int(rva)),
                ("argc", Json::int(argc)),
                ("arg_setup", obj(vec![("0", obj(vec![("const", Json::int(setup))]))])),
                ("arg_out_use", obj(vec![])),
                ("arg_out_flow", Json::Arr(vec![])),
            ])
        };
        let analyses = vec![obj(vec![
            ("module", Json::str("c.dll")),
            ("callsites", Json::Arr(vec![site(0x100, 4, 2), site(0x200, 4, 1), site(0x300, 2, 5)])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let mut results = obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
            ("prototype", Json::str("LPVOID Foo(LONGLONG a0, DWORD a2, DWORD a3);")),
            ("sig_evidence", Json::Arr(vec![
                Json::str("arg0:setup-const-3"), // 2+1 at register part 4
            ])),
        ]))]))]);
        attach(&mut results, &index);
        let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        let hit = anchors.get("per_tag").unwrap()
            .get("arg0:setup-const-3").unwrap().as_arr().unwrap();
        assert_eq!(hit.len(), 2);
        assert!(anchors.get("per_tag_unmatched").unwrap()
            .fields().is_empty());
        // Same sites, final argc corrected to 1 slot: the
        // tag generated at register part 2 (setup 5) is
        // unmatched, diagnostic totals[2] == claimed.
        let mut results2 = obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
            ("prototype", Json::str("DWORD Foo(DWORD a0);")),
            ("sig_evidence", Json::Arr(vec![
                Json::str("arg0:setup-const-5"),
            ])),
        ]))]))]);
        attach(&mut results2, &index);
        let anchors2 = results2.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        assert!(anchors2.get("per_tag").unwrap()
            .get("arg0:setup-const-5").unwrap().as_arr().unwrap()
            .is_empty());
        let diag = anchors2.get("per_tag_unmatched").unwrap()
            .get("arg0:setup-const-5").unwrap().clone();
        assert_eq!(diag.get("claimed").unwrap().as_i64(), Some(5));
        assert_eq!(diag.get("recomputed").unwrap().as_i64(), Some(0));
        let totals: Vec<i64> = diag.get("totals_by_register").unwrap()
            .as_arr().unwrap().iter()
            .map(|v| v.as_i64().unwrap()).collect();
        assert_eq!(totals, vec![0, 0, 5, 0, 3]);
    }

    #[test]
    fn per_tag_generation_provenance() {
        // Cycle 239 (AI6): a tag generated under register
        // part 2 whose final argc was corrected to 1 slot is
        // unmatched by re-derivation (previous test), but
        // reconciles exactly when the generation-time
        // provenance record names the contributing site.
        // Corrupt records (sum mismatch, unknown site) fail
        // closed to the unmatched diagnostic: no false anchor.
        let site = |rva: i64, argc: i64, setup: i64| {
            obj(vec![
                ("target_dll", Json::str("t.dll")),
                ("target_key", Json::str("Foo")),
                ("caller_rva", Json::int(rva)),
                ("argc", Json::int(argc)),
                ("arg_setup", obj(vec![("0", obj(vec![("const", Json::int(setup))]))])),
                ("arg_out_use", obj(vec![])),
                ("arg_out_flow", Json::Arr(vec![])),
            ])
        };
        let analyses = vec![obj(vec![
            ("module", Json::str("c.dll")),
            ("callsites", Json::Arr(vec![site(0x100, 4, 2), site(0x200, 4, 1), site(0x300, 2, 5)])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let entry = |prov_sites: Vec<Json>| {
            obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
                ("prototype", Json::str("DWORD Foo(DWORD a0);")),
                ("sig_evidence", Json::Arr(vec![
                    Json::str("arg0:setup-const-5"),
                ])),
                ("sig_tag_provenance", obj(vec![
                    ("arg0:setup-const-5", obj(vec![
                        ("gen_argc", Json::int(2)),
                        ("gen_register_part", Json::int(2)),
                        ("sites", Json::Arr(prov_sites)),
                    ])),
                ])),
            ]))]))])
        };
        let prov_site = |module: &str, rva: i64, mult: i64| {
            Json::Arr(vec![
                Json::str(module),
                Json::int(rva),
                Json::int(mult),
            ])
        };
        // Exact record: reconciles to anchor index 2, mult 5.
        let mut results = entry(vec![prov_site("c.dll", 0x300, 5)]);
        attach(&mut results, &index);
        let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        let hit = anchors.get("per_tag").unwrap()
            .get("arg0:setup-const-5").unwrap().as_arr().unwrap();
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].as_arr().unwrap()[0].as_i64(), Some(2));
        assert_eq!(hit[0].as_arr().unwrap()[1].as_i64(), Some(5));
        assert!(anchors.get("per_tag_unmatched").unwrap()
            .fields().is_empty());
        // Sum mismatch and unknown site: fail closed.
        for bad in [
            vec![prov_site("c.dll", 0x300, 4)],
            vec![prov_site("c.dll", 0x999, 5)],
            vec![prov_site("other.dll", 0x300, 5)],
        ] {
            let mut results = entry(bad);
            attach(&mut results, &index);
            let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
                .and_then(|e| e.get("sig_anchors")).unwrap().clone();
            assert!(anchors.get("per_tag").unwrap()
                .get("arg0:setup-const-5").unwrap().as_arr().unwrap()
                .is_empty());
            assert!(anchors.get("per_tag_unmatched").unwrap()
                .get("arg0:setup-const-5").is_some());
        }
    }

    #[test]
    fn per_tag_external_record() {
        // Cycle 242 (AJ2/P92): a clone receiver whose
        // provenance sites target a donor declaration (here
        // a different target key, so the sites are in the
        // anchor index but not in the receiver's callsite
        // set) stays unmatched in `per_tag` and gains a
        // donor-side `per_tag_external` reference.  Sum
        // mismatch, a site absent from the index universe,
        // and the all-local case record nothing external
        // (fail closed, no misattribution).
        let site = |target_dll: &str, target_key: &str, rva: i64| {
            obj(vec![
                ("target_dll", Json::str(target_dll)),
                ("target_key", Json::str(target_key)),
                ("caller_rva", Json::int(rva)),
                ("argc", Json::int(1)),
                ("arg_setup", obj(vec![("0", obj(vec![("const", Json::int(1))]))])),
                ("arg_out_use", obj(vec![])),
                ("arg_out_flow", Json::Arr(vec![])),
            ])
        };
        let analyses = vec![obj(vec![
            ("module", Json::str("c.dll")),
            ("callsites", Json::Arr(vec![
                site("t.dll", "Foo", 0x100),     // receiver site
                site("donor.dll", "Bar", 0x300), // donor site
            ])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let entry = |prov_sites: Vec<Json>| {
            obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
                ("prototype", Json::str("DWORD Foo(DWORD a0);")),
                ("sig_evidence", Json::Arr(vec![
                    Json::str("arg0:setup-const-5"),
                ])),
                ("sig_tag_provenance", obj(vec![
                    ("arg0:setup-const-5", obj(vec![
                        ("gen_argc", Json::int(1)),
                        ("gen_register_part", Json::int(1)),
                        ("sites", Json::Arr(prov_sites)),
                    ])),
                ])),
            ]))]))])
        };
        let prov_site = |module: &str, rva: i64, mult: i64| {
            Json::Arr(vec![
                Json::str(module),
                Json::int(rva),
                Json::int(mult),
            ])
        };
        // Valid external reference: per_tag stays empty,
        // external records the donor site verbatim.
        let mut results = entry(vec![prov_site("c.dll", 0x300, 5)]);
        attach(&mut results, &index);
        let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        assert!(anchors.get("per_tag").unwrap()
            .get("arg0:setup-const-5").unwrap().as_arr().unwrap()
            .is_empty());
        let ext = anchors.get("per_tag_external").unwrap()
            .get("arg0:setup-const-5").unwrap().as_arr().unwrap();
        assert_eq!(ext.len(), 1);
        let rec = ext[0].as_arr().unwrap();
        assert_eq!(rec[0].as_str(), Some("c.dll"));
        assert_eq!(rec[1].as_i64(), Some(0x300));
        assert_eq!(rec[2].as_i64(), Some(5));
        // Fail closed: sum mismatch / site absent from the
        // index universe / unknown caller module.
        for bad in [
            vec![prov_site("c.dll", 0x300, 4)],
            vec![prov_site("c.dll", 0x999, 5)],
            vec![prov_site("other.dll", 0x300, 5)],
            vec![prov_site("c.dll", 0x300, 3), prov_site("c.dll", 0x999, 2)],
        ] {
            let mut results = entry(bad);
            attach(&mut results, &index);
            let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
                .and_then(|e| e.get("sig_anchors")).unwrap().clone();
            assert!(anchors.get("per_tag_external").unwrap()
                .fields().is_empty());
            assert!(anchors.get("per_tag").unwrap()
                .get("arg0:setup-const-5").unwrap().as_arr().unwrap()
                .is_empty());
        }
        // All-local provenance is the per_tag path: it
        // reconciles there and records nothing external.
        let mut results = entry(vec![prov_site("c.dll", 0x100, 5)]);
        attach(&mut results, &index);
        let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        assert_eq!(anchors.get("per_tag").unwrap()
            .get("arg0:setup-const-5").unwrap().as_arr().unwrap()
            .len(), 1);
        assert!(anchors.get("per_tag_external").unwrap()
            .fields().is_empty());
        // Masked source (empty index): no external record.
        let mut results = entry(vec![prov_site("c.dll", 0x300, 5)]);
        attach(&mut results, &build_index(&[]));
        let anchors = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors")).unwrap().clone();
        assert!(anchors.get("per_tag_external").unwrap()
            .fields().is_empty());
    }

    #[test]
    fn per_tag_width_remap_fallback() {
        // Census generated at slot positions 0..3 under
        // register argc 4; the width layer folded slots
        // 0-1 into one LONGLONG parameter and remapped
        // evidence positions (slot1 -> arg0, slot2 -> arg1,
        // slot3 -> arg2).  The remapped tags must reconcile
        // through the unique-candidate fallback, and a tag
        // no candidate reproduces stays empty.
        let site = |rva: i64| {
            obj(vec![
                ("target_dll", Json::str("t.dll")),
                ("target_key", Json::str("Foo")),
                ("caller_rva", Json::int(rva)),
                ("argc", Json::int(4)),
                ("arg_setup", obj(vec![
                    ("0", obj(vec![("const", Json::int(2))])),
                    ("1", obj(vec![("const", Json::int(58))])),
                    ("2", obj(vec![("const", Json::int(64))])),
                    ("3", obj(vec![("const", Json::int(69))])),
                ])),
                ("arg_out_use", obj(vec![])),
                ("arg_out_flow", Json::Arr(vec![])),
            ])
        };
        let analyses = vec![obj(vec![
            ("module", Json::str("c.dll")),
            ("callsites", Json::Arr(vec![site(0x100)])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let mut results = obj(vec![("t.dll", obj(vec![("Foo", obj(vec![
            ("prototype", Json::str("LPVOID Foo(LONGLONG a0, DWORD a2, DWORD a3);")),
            ("sig_evidence", Json::Arr(vec![
                Json::str("arg0:setup-const-2"),   // low half, direct
                Json::str("arg0:setup-const-58"),  // high half, remapped
                Json::str("arg1:setup-const-64"),  // slot2, shifted
                Json::str("arg2:setup-const-69"),  // slot3, shifted
                Json::str("arg1:setup-const-7"),   // no candidate
            ])),
        ]))]))]);
        attach(&mut results, &index);
        let pt = results.get("t.dll").and_then(|m| m.get("Foo"))
            .and_then(|e| e.get("sig_anchors"))
            .and_then(|a| a.get("per_tag")).unwrap().clone();
        for tag in [
            "arg0:setup-const-2",
            "arg0:setup-const-58",
            "arg1:setup-const-64",
            "arg2:setup-const-69",
        ] {
            assert_eq!(
                pt.get(tag).unwrap().as_arr().unwrap().len(),
                1,
                "{tag}"
            );
        }
        assert!(pt.get("arg1:setup-const-7").unwrap()
            .as_arr().unwrap().is_empty());
    }

    #[test]
    fn forwarded_anchor_resolution() {
        // Ordinal and name forwarder forms resolve to the
        // donor slot (kind 10); an unresolvable name records
        // nothing (fail closed).  Non-forwarder entries get
        // an explicit empty array.
        let exp = |key: &str, ord: i64, fwd: Json| {
            obj(vec![
                ("key", Json::str(key)),
                ("ordinal", Json::int(ord)),
                ("rva", Json::int(0x1000)),
                ("forwarder", fwd),
            ])
        };
        let analyses = vec![
            obj(vec![
                ("module", Json::str("donor.dll")),
                ("callsites", Json::Arr(vec![])),
                ("exports", Json::Arr(vec![
                    exp("Bar", 42, Json::Null),
                ])),
                ("owncode", obj(vec![("Bar", obj(vec![]))])),
            ]),
            obj(vec![
                ("module", Json::str("fwd.dll")),
                ("callsites", Json::Arr(vec![])),
                ("exports", Json::Arr(vec![
                    exp("ByOrd", 1, Json::str("DONOR.#42")),
                    exp("ByName", 2, Json::str("DONOR.Bar")),
                    exp("Lost", 3, Json::str("DONOR.Nope")),
                    exp("Plain", 4, Json::Null),
                ])),
                ("owncode", obj(vec![("Plain", obj(vec![]))])),
            ]),
        ];
        let index = build_index(&analyses);
        let entry = |name: &str| {
            obj(vec![
                ("prototype",
                 Json::str(&format!("DWORD {name}(void);"))),
                ("sig_evidence", Json::Arr(vec![])),
            ])
        };
        let mut results = obj(vec![("fwd.dll", obj(vec![
            ("ByOrd", entry("ByOrd")),
            ("ByName", entry("ByName")),
            ("Lost", entry("Lost")),
            ("Plain", entry("Plain")),
        ]))]);
        attach(&mut results, &index);
        let fwd_of = |name: &str| {
            results.get("fwd.dll").and_then(|m| m.get(name))
                .and_then(|e| e.get("sig_anchors"))
                .and_then(|a| a.get("forwarded"))
                .and_then(|v| v.as_arr()).unwrap().clone()
        };
        let want = vec![Json::Arr(vec![
            Json::str("donor.dll"),
            Json::int(42),
            Json::int(SITE_FORWARDED_SLOT),
        ])];
        assert_eq!(fwd_of("ByOrd"), want);
        assert_eq!(fwd_of("ByName"), want);
        assert!(fwd_of("Lost").is_empty());
        assert!(fwd_of("Plain").is_empty());
    }

    #[test]
    fn provider_sites_move_into_contract_anchor() {
        // Kind 11/12 sites recorded in the parallel field by
        // the provider gate land in sig_anchors.contract and
        // the parallel field is removed.
        let analyses = vec![obj(vec![
            ("module", Json::str("p.dll")),
            ("callsites", Json::Arr(vec![])),
            ("exports", Json::Arr(vec![])),
            ("owncode", obj(vec![])),
        ])];
        let index = build_index(&analyses);
        let site = |rva: i64, kind: i64| {
            Json::Arr(vec![
                Json::str("filesys.dll"),
                Json::int(rva),
                Json::int(kind),
            ])
        };
        let mut results = obj(vec![("p.dll", obj(vec![(
            "FSD_Read",
            obj(vec![
                ("prototype",
                 Json::str("DWORD FSD_Read(DWORD a0);")),
                ("sig_evidence", Json::Arr(vec![
                    Json::str("provider-slot:Read"),
                ])),
                ("sig_contract_sites", Json::Arr(vec![
                    site(0x2000, SITE_PROVIDER_TABLE),
                    site(0x3100, SITE_PROVIDER_DISPATCH),
                ])),
            ]),
        )]))]);
        attach(&mut results, &index);
        let e = results.get("p.dll").and_then(|m| m.get("FSD_Read"))
            .unwrap();
        assert!(e.get("sig_contract_sites").is_none());
        let contract = e.get("sig_anchors")
            .and_then(|a| a.get("contract"))
            .and_then(|v| v.as_arr()).unwrap();
        assert_eq!(contract.len(), 2);
        assert!(contract.contains(&site(0x2000, SITE_PROVIDER_TABLE)));
        assert!(contract
            .contains(&site(0x3100, SITE_PROVIDER_DISPATCH)));
    }
}

#[cfg(test)]
mod forwarder_pooling_tests {
    use super::*;
    use crate::model::Json;

    fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn anchors_pool_across_forwarder_identity() {
        // One site imports through the forwarder name (a.dll
        // Foo -> b.dll Baz), one imports the target directly.
        // Both members must carry both anchors; with pooling
        // disabled each carries only its direct site.
        let analyses = vec![
            obj(vec![
                ("module", Json::str("caller.dll")),
                (
                    "callsites",
                    Json::Arr(vec![
                        obj(vec![
                            ("target_dll", Json::str("a.dll")),
                            ("target_key", Json::str("Foo")),
                            ("caller_rva", Json::int(0x1000)),
                            ("argc", Json::int(2)),
                        ]),
                        obj(vec![
                            ("target_dll", Json::str("b.dll")),
                            ("target_key", Json::str("Baz")),
                            ("caller_rva", Json::int(0x2000)),
                            ("argc", Json::int(2)),
                        ]),
                    ]),
                ),
                ("exports", Json::Arr(vec![])),
                ("owncode", obj(vec![])),
            ]),
            obj(vec![
                ("module", Json::str("a.dll")),
                ("callsites", Json::Arr(vec![])),
                (
                    "exports",
                    Json::Arr(vec![obj(vec![
                        ("key", Json::str("Foo")),
                        ("ordinal", Json::int(1)),
                        ("rva", Json::int(0x3000)),
                        ("forwarder", Json::str("B.Baz")),
                    ])]),
                ),
                ("owncode", obj(vec![])),
            ]),
            obj(vec![
                ("module", Json::str("b.dll")),
                ("callsites", Json::Arr(vec![])),
                (
                    "exports",
                    Json::Arr(vec![obj(vec![
                        ("key", Json::str("Baz")),
                        ("ordinal", Json::int(7)),
                        ("rva", Json::int(0x4000)),
                        ("forwarder", Json::Null),
                    ])]),
                ),
                ("owncode", obj(vec![("Baz", obj(vec![]))])),
            ]),
        ];
        let pooled = build_index(&analyses);
        for key in [
            ("a.dll".to_string(), "Foo".to_string()),
            ("b.dll".to_string(), "Baz".to_string()),
        ] {
            assert_eq!(pooled.callsites.get(&key).map(|v| v.len()), Some(2));
            assert_eq!(pooled.site_attrs.get(&key).map(|v| v.len()), Some(2));
        }
        let unpooled = build_index_with_pooling(&analyses, false);
        for key in [
            ("a.dll".to_string(), "Foo".to_string()),
            ("b.dll".to_string(), "Baz".to_string()),
        ] {
            assert_eq!(unpooled.callsites.get(&key).map(|v| v.len()), Some(1));
        }
    }
}
