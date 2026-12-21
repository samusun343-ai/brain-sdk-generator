//! Label-source census harness (cycle 25, R4).
//!
//! Measurement only, from the device image alone: (1) Thumb/ARM
//! discrimination census from `.pdata` entries (the is32 bit the
//! engine already consumes for scan bounds) mapped onto exports,
//! plus export/entry RVA parity; (2) MSVC-mangled export census
//! via the existing demangler (argc and argument type classes).
//! No label grading happens here; exact/observation grading is in
//! the cycle analysis. Reproducible from emmc.img only via
//! `wince-analyzer label-census <emmc.img>` (development
//! subcommand). Not consumed by the inference engine.

use crate::infer::obj;
use crate::model::Json;
use crate::msvc_demangle::demangle_msvc;
use crate::pdata::parse_pdata;
use crate::pe::parse_pe;
use std::collections::BTreeMap;

pub fn label_census_json(modules: &[(String, Vec<u8>)]) -> Json {
    let mut mod_rows: Vec<Json> = Vec::new();
    let mut demangle_rows: Vec<Json> = Vec::new();
    let mut odd_rows: Vec<Json> = Vec::new();
    let (mut pdata_total, mut pdata_thumb) = (0i64, 0i64);
    let (mut exp_total, mut exp_odd, mut exp_pdata_thumb, mut exp_pdata_arm, mut exp_pdata_none) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    let mut modules_with_thumb: Vec<Json> = Vec::new();
    for (name, data) in modules {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let pd = parse_pdata(&pe, data);
        pdata_total += pd.entries.len() as i64;
        pdata_thumb += pd.n_thumb as i64;
        if pd.n_thumb > 0 {
            modules_with_thumb.push(obj(vec![
                ("module", Json::str(name)),
                ("pdata_entries", Json::int(pd.entries.len() as i64)),
                ("pdata_thumb", Json::int(pd.n_thumb as i64)),
            ]));
        }
        let (mut m_exp, mut m_odd, mut m_thumb, mut m_arm, mut m_none) = (0i64, 0, 0, 0, 0);
        for e in &pe.exports {
            m_exp += 1;
            if e.rva & 1 != 0 {
                m_odd += 1;
                odd_rows.push(obj(vec![
                    ("module", Json::str(name)),
                    ("name", e.name.as_deref().map(Json::str).unwrap_or(Json::Null)),
                    ("ordinal", Json::int(e.ordinal as i64)),
                    ("rva", Json::str(&format!("0x{:x}", e.rva))),
                    ("forwarder", e.forwarder.as_deref().map(Json::str).unwrap_or(Json::Null)),
                    ("pdata_at_even", Json::Bool(pd.by_start.contains_key(&(e.rva & !1)))),
                ]));
            }
            match pd.by_start.get(&(e.rva & !1)) {
                Some(p) if p.is_thumb() => m_thumb += 1,
                Some(_) => m_arm += 1,
                None => m_none += 1,
            }
            if let Some(n) = &e.name {
                if n.starts_with('?') {
                    let d = demangle_msvc(n);
                    demangle_rows.push(obj(vec![
                        ("module", Json::str(name)),
                        ("name", Json::str(n)),
                        ("ordinal", Json::int(e.ordinal as i64)),
                        (
                            "demangled",
                            match &d {
                                Some((ret, args, member, is_static, ctor)) => obj(vec![
                                    (
                                        "ret",
                                        ret.map(Json::str).unwrap_or(Json::Null),
                                    ),
                                    (
                                        "args",
                                        Json::Arr(
                                            args.iter().map(|a| Json::str(a)).collect(),
                                        ),
                                    ),
                                    ("member", Json::Bool(*member)),
                                    ("static", Json::Bool(*is_static)),
                                    ("ctor", Json::Bool(*ctor)),
                                ]),
                                None => Json::Null,
                            },
                        ),
                    ]));
                }
            }
        }
        exp_total += m_exp;
        exp_odd += m_odd;
        exp_pdata_thumb += m_thumb;
        exp_pdata_arm += m_arm;
        exp_pdata_none += m_none;
        mod_rows.push(obj(vec![
            ("module", Json::str(name)),
            ("entry_rva_odd", Json::Bool(pe.entry_rva & 1 != 0)),
            ("pdata_source", Json::str(&pd.source)),
            ("pdata_entries", Json::int(pd.entries.len() as i64)),
            ("pdata_thumb", Json::int(pd.n_thumb as i64)),
            ("pdata_raw", Json::int(pd.n_raw as i64)),
            ("exports", Json::int(m_exp)),
            ("exports_rva_odd", Json::int(m_odd)),
            ("exports_pdata_thumb", Json::int(m_thumb)),
            ("exports_pdata_arm", Json::int(m_arm)),
            ("exports_pdata_none", Json::int(m_none)),
        ]));
    }
    // Demangle aggregates.
    let mut argc_dist: BTreeMap<i64, i64> = BTreeMap::new();
    let mut type_dist: BTreeMap<String, i64> = BTreeMap::new();
    let (mut dem_ok, mut dem_ge5) = (0i64, 0i64);
    for r in &demangle_rows {
        if let Json::Obj(fields) = r {
            for (k, v) in fields {
                if k == "demangled" {
                    if let Json::Obj(df) = v {
                        dem_ok += 1;
                        for (dk, dv) in df {
                            if dk == "args" {
                                if let Json::Arr(args) = dv {
                                    *argc_dist.entry(args.len() as i64).or_default() += 1;
                                    if args.len() >= 5 {
                                        dem_ge5 += 1;
                                    }
                                    for a in args {
                                        if let Json::Str(s) = a {
                                            *type_dist.entry(s.clone()).or_default() += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    obj(vec![
        (
            "thumb",
            obj(vec![
                ("modules", Json::int(mod_rows.len() as i64)),
                ("pdata_entries", Json::int(pdata_total)),
                ("pdata_thumb", Json::int(pdata_thumb)),
                ("exports", Json::int(exp_total)),
                ("exports_rva_odd", Json::int(exp_odd)),
                ("exports_pdata_thumb", Json::int(exp_pdata_thumb)),
                ("exports_pdata_arm", Json::int(exp_pdata_arm)),
                ("exports_pdata_none", Json::int(exp_pdata_none)),
                ("modules_with_thumb", Json::Arr(modules_with_thumb)),
                ("odd_exports", Json::Arr(odd_rows)),
                ("per_module", Json::Arr(mod_rows)),
            ]),
        ),
        (
            "demangle",
            obj(vec![
                ("mangled_exports", Json::int(demangle_rows.len() as i64)),
                ("demangled", Json::int(dem_ok)),
                ("argc_ge5", Json::int(dem_ge5)),
                (
                    "argc_dist",
                    Json::Arr(
                        argc_dist
                            .iter()
                            .map(|(k, v)| {
                                obj(vec![
                                    ("argc", Json::int(*k)),
                                    ("count", Json::int(*v)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "arg_type_dist",
                    Json::Arr(
                        type_dist
                            .iter()
                            .map(|(k, v)| {
                                obj(vec![
                                    ("type", Json::str(k)),
                                    ("count", Json::int(*v)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("rows", Json::Arr(demangle_rows)),
            ]),
        ),
    ])
}
