//! PSL descriptor-info label extraction (cycle 13, Q1 / P19).
//!
//! Reads the kernel PSL dispatch tables *from the device image*
//! (trap derivation + dynamic-registration derivation, both
//! image-derived; no built-in table, no dictionary, no name
//! semantics) and emits, for every trap-census stub row, the
//! descriptor info entry that the kernel loader consumes:
//! `info_argc = info_e0 & argc_mask`, where `argc_mask` itself
//! is read out of the loader code in the image. The raw
//! `info_e0`/`info_e1`, descriptor/entry addresses, impl
//! address, stub purity and sharing counts are emitted as
//! provenance so label grading (exact / refutation /
//! observation) happens in the analysis, not here.
//!
//! This is a measurement harness: it does not change any
//! inference decision. Reproducible from emmc.img only via
//! `wince-analyzer psl-labels <emmc.img>` (development
//! subcommand, like `trap`/`dynreg`).

use crate::dynreg::derive_dynamic_registration;
use crate::infer::obj;
use crate::model::Json;
use crate::trap::{derive_from_mods, is_code, owner_mod, stub_purity, Mod};

/// Owncode scan of an impl VA (frame-tracked stack reads and
/// body-use positions), for cross-checking info_argc against
/// what the server implementation actually reads.
fn impl_scan(mods: &[Mod], va: Option<u32>) -> Json {
    let va = match va {
        Some(v) if v != 0 => v,
        _ => return Json::Null,
    };
    let m = match owner_mod(mods, va) {
        Some(m) => m,
        None => return Json::Null,
    };
    let thumb = va & 1 != 0;
    let rva = (va & !1).wrapping_sub(m.base);
    // Function start: greatest pdata start <= rva.
    let idx = match m.starts.binary_search(&rva) {
        Ok(i) => i,
        Err(0) => return Json::Null,
        Err(i) => i - 1,
    };
    let start = m.starts[idx];
    if rva - start > 16 {
        // Impl pointer does not land on a function entry;
        // scanning from a guessed start would fabricate reads.
        return obj(vec![
            ("module", Json::str(&m.name)),
            ("entry_offset", Json::int((rva - start) as i64)),
            ("scan", Json::Null),
        ]);
    }
    let end = m.func_end(start);
    let oc = crate::scan::scan_function_owncode(&m.pe, &m.data, start, end, thumb);
    let mut used: Vec<i64> = Vec::new();
    used.extend(oc.arg_arith.iter().copied());
    used.extend(oc.arg_test0.iter().copied());
    used.extend(oc.arg_test0_ext.iter().copied());
    used.extend(oc.arg_call.iter().copied());
    used.extend(oc.arg_deref.iter().map(|p| *p as i64));
    used.sort_unstable();
    used.dedup();
    obj(vec![
        ("module", Json::str(&m.name)),
        ("entry_offset", Json::int((rva - start) as i64)),
        (
            "scan",
            obj(vec![
                (
                    "owncode_argc",
                    oc.argc.map(Json::int).unwrap_or(Json::Null),
                ),
                (
                    "argc_reg",
                    oc.argc_reg.map(Json::int).unwrap_or(Json::Null),
                ),
                ("argc_stack", Json::int(oc.argc_stack)),
                ("is_thunk", Json::Bool(oc.is_thunk)),
                ("is_stub", Json::Bool(oc.is_stub)),
                ("n_insns", Json::int(oc.n_insns as i64)),
                (
                    "body_use_positions",
                    Json::Arr(used.iter().map(|p| Json::int(*p)).collect()),
                ),
                (
                    "arg_deref_positions",
                    Json::Arr(oc.arg_deref.iter().map(|p| Json::int(*p as i64)).collect()),
                ),
            ]),
        ),
    ])
}
use std::collections::{HashMap, HashSet};

fn hex(v: u32) -> Json {
    Json::str(&format!("0x{v:x}"))
}

fn opt_hex(v: Option<u32>) -> Json {
    v.map(hex).unwrap_or(Json::Null)
}

/// Extract PSL info rows for ROM modules `(name, pe_bytes)`.
pub fn psl_labels_json(modules: &[(String, Vec<u8>)]) -> Json {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    let drv = derive_from_mods(&mods);
    let dyn_doc = derive_dynamic_registration(&mods, &drv);
    let loader = drv.loader.clone();
    let argc_mask: i64 = loader.as_ref().map(|l| l.argc_mask).unwrap_or(0xf);
    let esz: u32 = loader
        .as_ref()
        .map(|l| 1u32 << l.entry_shift)
        .unwrap_or(8);
    let mod_by_name: HashMap<&str, &Mod> =
        mods.iter().map(|m| (m.name.as_str(), m)).collect();

    // Names per trap and impl sharing, for uniqueness grading.
    let mut names_per_trap: HashMap<(i64, i64), HashSet<String>> = HashMap::new();
    for r in &drv.rows {
        if let Some(name) = &r.name {
            names_per_trap
                .entry((r.bucket, r.u))
                .or_default()
                .insert(name.clone());
        }
    }

    // Descriptor / slot summaries.
    let mut buckets: Vec<Json> = Vec::new();
    for (b, d) in &drv.registered {
        buckets.push(obj(vec![
            ("bucket", Json::int(*b)),
            ("source", Json::str("registered-descriptor")),
            ("sig", Json::str(&d.sig)),
            ("server_id", Json::int(d.server_id as i64)),
            ("count", Json::int(d.count as i64)),
            ("descriptor_va", hex(d.va)),
            ("descriptor_module", Json::str(&d.module)),
            ("table_a_va", hex(d.table_a)),
            ("table_a_owner", Json::str(&d.table_a_owner)),
            ("table_b_va", hex(d.table_b)),
            ("table_b_owner", Json::str(&d.table_b_owner)),
            ("info_va", hex(d.info)),
            ("info_owner", Json::str(&d.info_owner)),
        ]));
    }
    for (b, s) in &dyn_doc.slots {
        buckets.push(obj(vec![
            ("bucket", Json::int(*b as i64)),
            ("source", Json::str("dynamic-registration")),
            ("sig", Json::str(&s.sig)),
            ("count", Json::int(s.count as i64)),
            ("descriptor_module", Json::str(&s.module)),
            ("table_user_va", hex(s.table_user_va)),
            ("table_kernel_va", hex(s.table_kernel_va)),
            ("info_va", hex(s.info_va)),
        ]));
    }
    let null_copy: Vec<Json> = dyn_doc
        .null_copy_slots
        .iter()
        .flat_map(|(b, v)| {
            v.iter().map(move |(sig, count, module)| {
                obj(vec![
                    ("bucket", Json::int(*b as i64)),
                    ("sig", Json::str(sig)),
                    ("count", Json::int(*count as i64)),
                    ("module", Json::str(module)),
                ])
            })
        })
        .collect();

    // Every descriptor/slot entry, named or not (denominator).
    let mut entries: Vec<Json> = Vec::new();
    for (b, d) in &drv.registered {
        let om_b = mod_by_name.get(d.table_b_owner.as_str()).copied();
        let om_a = mod_by_name.get(d.table_a_owner.as_str()).copied();
        let om_i = mod_by_name.get(d.info_owner.as_str()).copied();
        for u in 0..d.count as i64 {
            let impl_b = om_b.and_then(|m| m.dw(d.table_b.wrapping_add((u as u32) * 4)));
            let impl_a = om_a.and_then(|m| m.dw(d.table_a.wrapping_add((u as u32) * 4)));
            let e0 = om_i.and_then(|m| m.dw(d.info.wrapping_add((u as u32) * esz)));
            let e1 = om_i.and_then(|m| m.dw(d.info.wrapping_add((u as u32) * esz + 4)));
            entries.push(obj(vec![
                ("bucket", Json::int(*b)),
                ("u", Json::int(u)),
                ("source", Json::str("registered-descriptor")),
                ("sig", Json::str(&d.sig)),
                ("impl_user_va", opt_hex(impl_a)),
                ("impl_kernel_va", opt_hex(impl_b)),
                (
                    "impl_kernel_is_code",
                    Json::Bool(impl_b.map(|v| v != 0 && is_code(&mods, v)).unwrap_or(false)),
                ),
                ("info_entry_va", hex(d.info.wrapping_add((u as u32) * esz))),
                ("info_e0", opt_hex(e0)),
                ("info_e1", opt_hex(e1)),
                (
                    "info_argc",
                    e0.map(|v| Json::int((v as i64) & argc_mask))
                        .unwrap_or(Json::Null),
                ),
                ("impl_scan", impl_scan(&mods, impl_b)),
            ]));
        }
    }
    for (b, s) in &dyn_doc.slots {
        for e in &s.entries {
            entries.push(obj(vec![
                ("bucket", Json::int(*b as i64)),
                ("u", Json::int(e.u as i64)),
                ("source", Json::str("dynamic-registration")),
                ("sig", Json::str(&s.sig)),
                ("impl_user_va", hex(e.impl_user)),
                ("impl_kernel_va", hex(e.impl_kernel)),
                (
                    "impl_kernel_is_code",
                    Json::Bool(e.impl_kernel != 0 && is_code(&mods, e.impl_kernel)),
                ),
                (
                    "info_entry_va",
                    hex(s.info_va.wrapping_add(e.u * esz)),
                ),
                ("info_e0", hex(e.info_e0)),
                ("info_e1", hex(e.info_e1)),
                (
                    "info_argc",
                    Json::int((e.info_e0 as i64) & argc_mask),
                ),
                ("impl_scan", impl_scan(&mods, Some(e.impl_kernel))),
            ]));
        }
    }

    // Stub stack transformation classification lives in
    // trap::stub_stack_slots (shared with the apply gates).
    let stub_stack_slots = |m: &Mod, name: &str| -> Vec<Json> {
        crate::trap::stub_stack_slots(m, name)
            .into_iter()
            .map(|(pos, kind, origin)| {
                obj(vec![
                    ("pos", Json::int(pos)),
                    ("kind", Json::str(kind)),
                    ("origin", Json::str(&origin)),
                ])
            })
            .collect()
    };

    // Census stub rows joined to their info entry.
    let entry_key = |b: i64, u: i64| (b, u);
    let mut entry_map: HashMap<(i64, i64), &Json> = HashMap::new();
    for e in &entries {
        let b = e.get("bucket").and_then(|v| v.as_i64()).unwrap_or(-1);
        let u = e.get("u").and_then(|v| v.as_i64()).unwrap_or(-1);
        entry_map.insert(entry_key(b, u), e);
    }
    let mut rows: Vec<Json> = Vec::new();
    for r in &drv.rows {
        let ent = entry_map.get(&(r.bucket, r.u)).copied();
        let (pure, why) = match (&r.name, mod_by_name.get(r.module.as_str())) {
            (Some(name), Some(m)) => stub_purity(m, name),
            _ => (false, "no-name-or-module".to_string()),
        };
        let export = r.name.as_ref().and_then(|name| {
            mod_by_name
                .get(r.module.as_str())
                .and_then(|m| m.exports.get(&Some(name.clone())))
        });
        rows.push(obj(vec![
            ("module", Json::str(&r.module)),
            (
                "name",
                r.name.as_ref().map(|n| Json::str(n)).unwrap_or(Json::Null),
            ),
            (
                "ordinal",
                export.map(|e| Json::int(e.ordinal as i64)).unwrap_or(Json::Null),
            ),
            (
                "forwarder",
                export
                    .and_then(|e| e.forwarder.as_ref().map(|f| Json::str(f)))
                    .unwrap_or(Json::Null),
            ),
            ("trap_va", hex(r.trap)),
            ("bucket", Json::int(r.bucket)),
            ("u", Json::int(r.u)),
            ("via", Json::str(r.via)),
            (
                "slot",
                r.slot.map(Json::int).unwrap_or(Json::Null),
            ),
            (
                "names_per_trap",
                Json::int(
                    names_per_trap
                        .get(&(r.bucket, r.u))
                        .map(|s| s.len() as i64)
                        .unwrap_or(0),
                ),
            ),
            (
                "stub_n_insns",
                Json::int(match (&r.name, mod_by_name.get(r.module.as_str())) {
                    (Some(name), Some(m)) => m
                        .exports
                        .get(&Some(name.clone()))
                        .map(|e| {
                            let rva = e.rva & !1;
                            ((m.func_end(rva) - rva) / 4) as i64
                        })
                        .unwrap_or(0),
                    _ => 0,
                }),
            ),
            ("stub_pure", Json::Bool(pure)),
            ("stub_purity", Json::str(&why)),
            (
                "stub_stack_slots",
                Json::Arr(match (&r.name, mod_by_name.get(r.module.as_str())) {
                    (Some(name), Some(m)) => stub_stack_slots(m, name),
                    _ => Vec::new(),
                }),
            ),
            (
                "entry_source",
                ent.and_then(|e| e.get("source").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "sig",
                ent.and_then(|e| e.get("sig").cloned()).unwrap_or(Json::Null),
            ),
            (
                "impl_user_va",
                ent.and_then(|e| e.get("impl_user_va").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "impl_kernel_va",
                ent.and_then(|e| e.get("impl_kernel_va").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "impl_kernel_is_code",
                ent.and_then(|e| e.get("impl_kernel_is_code").cloned())
                    .unwrap_or(Json::Bool(false)),
            ),
            (
                "info_entry_va",
                ent.and_then(|e| e.get("info_entry_va").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "info_e0",
                ent.and_then(|e| e.get("info_e0").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "info_e1",
                ent.and_then(|e| e.get("info_e1").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "info_argc",
                ent.and_then(|e| e.get("info_argc").cloned())
                    .unwrap_or(Json::Null),
            ),
            (
                "impl_scan",
                ent.and_then(|e| e.get("impl_scan").cloned())
                    .unwrap_or(Json::Null),
            ),
        ]));
    }

    obj(vec![
        ("format", Json::str("psl-info-labels/1")),
        (
            "derivation",
            obj(vec![
                ("applied", Json::Bool(drv.applied)),
                (
                    "reason",
                    drv.reason.as_ref().map(|r| Json::str(r)).unwrap_or(Json::Null),
                ),
                ("argc_mask", Json::int(argc_mask)),
                ("entry_size", Json::int(esz as i64)),
                (
                    "loader_va",
                    loader.as_ref().map(|l| hex(l.va)).unwrap_or(Json::Null),
                ),
                ("census_rows", Json::int(drv.rows.len() as i64)),
                ("census_valid", Json::int(drv.census_valid as i64)),
                ("census_invalid", Json::int(drv.census_invalid as i64)),
                (
                    "census_out_of_scope",
                    Json::int(drv.census_out_of_scope as i64),
                ),
                ("descriptors", Json::int(drv.descriptors as i64)),
                (
                    "dynreg_candidates",
                    Json::int(dyn_doc.candidates as i64),
                ),
                (
                    "dynreg_conflicts",
                    Json::int(dyn_doc.conflicts.len() as i64),
                ),
                (
                    "dynreg_rejected",
                    Json::int(dyn_doc.rejected.len() as i64),
                ),
            ]),
        ),
        ("buckets", Json::Arr(buckets)),
        ("null_copy_buckets", Json::Arr(null_copy)),
        ("entries", Json::Arr(entries)),
        ("rows", Json::Arr(rows)),
    ])
}

/// P14 frame-tracked stack-slot real-read census over every
/// ROM export: the owncode scan's stack-argument accounting
/// (sp_delta / fp_base / spill-slot exclusion) made explicit
/// per declaration, plus body-use positions >= 4.
pub fn stack_census_json(modules: &[(String, Vec<u8>)]) -> Json {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    let mut rows: Vec<Json> = Vec::new();
    for m in &mods {
        for name in &m.export_keys {
            let e = match m.exports.get(name) {
                Some(e) => e,
                None => continue,
            };
            if e.forwarder.is_some() {
                continue;
            }
            let thumb = e.rva & 1 != 0;
            let rva = e.rva & !1;
            if m.pe.rva_to_offset(rva).is_none() {
                continue;
            }
            let end = m.func_end(rva);
            let oc = crate::scan::scan_function_owncode(&m.pe, &m.data, rva, end, thumb);
            let mut used: Vec<i64> = Vec::new();
            used.extend(oc.arg_arith.iter().copied());
            used.extend(oc.arg_test0.iter().copied());
            used.extend(oc.arg_test0_ext.iter().copied());
            used.extend(oc.arg_call.iter().copied());
            used.extend(oc.arg_deref.iter().map(|p| *p as i64));
            used.sort_unstable();
            used.dedup();
            rows.push(obj(vec![
                ("module", Json::str(&m.name)),
                (
                    "name",
                    name.as_ref().map(|n| Json::str(n)).unwrap_or(Json::Null),
                ),
                ("ordinal", Json::int(e.ordinal as i64)),
                ("thumb", Json::Bool(thumb)),
                ("is_thunk", Json::Bool(oc.is_thunk)),
                ("is_stub", Json::Bool(oc.is_stub)),
                (
                    "owncode_argc",
                    oc.argc.map(Json::int).unwrap_or(Json::Null),
                ),
                (
                    "argc_reg",
                    oc.argc_reg.map(Json::int).unwrap_or(Json::Null),
                ),
                ("argc_stack", Json::int(oc.argc_stack)),
                ("frame_bytes", Json::int(oc.frame_bytes)),
                ("n_insns", Json::int(oc.n_insns as i64)),
                (
                    "stack_sources",
                    Json::Arr(oc.stack_sources.iter().map(|s| Json::str(s)).collect()),
                ),
                (
                    "body_use_positions",
                    Json::Arr(used.iter().map(|p| Json::int(*p)).collect()),
                ),
            ]));
        }
    }
    obj(vec![
        ("format", Json::str("stack-read-census/1")),
        ("rows", Json::Arr(rows)),
    ])
}

/// Disassemble one export (measurement harness for Q2 frame
/// adjudication). Returns text lines `addr word mnemonic ops`.
pub fn disasm_export(modules: &[(String, Vec<u8>)], module: &str, name: &str) -> Option<String> {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(n, data)| Mod::new(n.clone(), data.clone()))
        .collect();
    let m = mods.iter().find(|m| m.name.eq_ignore_ascii_case(module))?;
    let e = m.exports.get(&Some(name.to_string()))?;
    let thumb = e.rva & 1 != 0;
    let rva = e.rva & !1;
    let end = m.func_end(rva);
    let off = m.pe.rva_to_offset(rva)?;
    let len = (end - rva) as usize;
    let code = m.data.get(off..off + len)?;
    let insns = if thumb {
        crate::thumb::disasm_thumb(code, m.base.wrapping_add(rva))
    } else {
        crate::arm::disasm_arm(code, m.base.wrapping_add(rva))
    };
    let mut out = format!(
        "{} {} @{} rva=0x{:x} end_rva=0x{:x} thumb={} base=0x{:x}\n",
        m.name, name, e.ordinal, rva, end, thumb, m.base
    );
    for ins in &insns {
        out.push_str(&format!(
            "0x{:08x} {:08x} {} {}\n",
            ins.addr,
            ins.word,
            ins.mnemonic,
            crate::opstr::format_operands(ins)
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_modules_abstain() {
        let doc = psl_labels_json(&[]);
        assert_eq!(
            doc.get("format").and_then(|v| v.as_str()),
            Some("psl-info-labels/1")
        );
        let rows = doc.get("rows").and_then(|v| v.as_arr()).unwrap();
        assert!(rows.is_empty());
    }
}
