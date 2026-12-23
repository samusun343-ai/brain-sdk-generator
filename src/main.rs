//! Binary entry point.
//!
//! The product subcommands (analyze / extract / infer / generate /
//! verify / coverage / info / strip-nand) dispatch to
//! `wince_core::cli`. The remaining subcommands (dump, census,
//! trap, dyn, fp, own, tr, rom, proto, dispatch, round30, fw,
//! modscan, analyze-harness, analyze-all, infer-sig, callsites,
//! stub, words, link, naming, pseudo-one) are measurement /
//! differential harnesses kept from development; they are not
//! part of the documented CLI surface (see docs/usage.md).

use std::collections::BTreeMap;
use std::io::Write;
use wince_core::arm::disasm_arm;
use wince_core::pdata::parse_pdata;
use wince_core::owncode;
use wince_core::pe::parse_pe;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt_str(v: &Option<String>) -> String {
    match v {
        Some(s) => esc(s),
        None => "null".into(),
    }
}

fn module_files(dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let data = std::fs::read(format!("{dir}/{n}")).expect("read module");
            (n, data)
        })
        .collect()
}

fn dump(dir: &str) {
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let files = module_files(dir);
    writeln!(out, "[").unwrap();
    for (fi, (name, data)) in files.iter().enumerate() {
        let pe = parse_pe(data).unwrap_or_else(|e| panic!("{name}: {e}"));
        let pd = parse_pdata(&pe, data);
        let sections: Vec<String> = pe
            .sections
            .iter()
            .map(|s| {
                format!(
                    "[{},{},{},{},{},{}]",
                    esc(&s.name),
                    s.virtual_address,
                    s.virtual_size,
                    s.raw_size,
                    s.raw_offset,
                    s.characteristics
                )
            })
            .collect();
        let dirs: Vec<String> = pe
            .data_directories
            .iter()
            .map(|(a, b)| format!("[{a},{b}]"))
            .collect();
        let exports: Vec<String> = pe
            .exports
            .iter()
            .map(|e| {
                format!(
                    "[{},{},{},{}]",
                    e.ordinal,
                    opt_str(&e.name),
                    e.rva,
                    opt_str(&e.forwarder)
                )
            })
            .collect();
        let imports: Vec<String> = pe
            .imports
            .iter()
            .map(|i| {
                format!(
                    "[{},{},{},{}]",
                    esc(&i.dll),
                    opt_str(&i.name),
                    i.ordinal.map(|o| o.to_string()).unwrap_or("null".into()),
                    i.hint
                )
            })
            .collect();
        let entries: Vec<String> = pd
            .entries
            .iter()
            .map(|e| {
                format!(
                    "[{},{},{},{},{},{},{}]",
                    e.start_rva,
                    e.end_rva,
                    e.prologue_len,
                    e.length_insns,
                    e.is_arm32,
                    e.has_exception,
                    e.begin_va
                )
            })
            .collect();
        let notes: Vec<String> = pd.notes.iter().map(|n| esc(n)).collect();
        writeln!(
            out,
            "{{\"file\":{},\"machine\":{},\"characteristics\":{},\"timestamp\":{},\
             \"image_base\":{},\"entry_rva\":{},\"subsystem\":{},\
             \"subsystem_major\":{},\"subsystem_minor\":{},\"image_major\":{},\
             \"image_minor\":{},\"sections\":[{}],\"dirs\":[{}],\
             \"export_base\":{},\"export_dll_name\":{},\"exports\":[{}],\
             \"imports\":[{}],\"has_resources\":{},\"has_debug\":{},\
             \"pdata\":{{\"source\":{},\"notes\":[{}],\"n_raw\":{},\
             \"n_dropped\":{},\"n_invalid\":{},\"n_zero_length\":{},\
             \"n_thumb\":{},\"n_exception\":{},\"entries\":[{}]}}}}{}",
            esc(name),
            pe.machine,
            pe.characteristics,
            pe.timestamp,
            pe.image_base,
            pe.entry_rva,
            pe.subsystem,
            pe.subsystem_major,
            pe.subsystem_minor,
            pe.image_major,
            pe.image_minor,
            sections.join(","),
            dirs.join(","),
            pe.export_base,
            esc(&pe.export_dll_name),
            exports.join(","),
            imports.join(","),
            pe.has_resources,
            pe.has_debug,
            esc(&pd.source),
            notes.join(","),
            pd.n_raw,
            pd.n_dropped,
            pd.n_invalid,
            pd.n_zero_length,
            pd.n_thumb,
            pd.n_exception,
            entries.join(","),
            if fi + 1 < files.len() { "," } else { "" }
        )
        .unwrap();
    }
    writeln!(out, "]").unwrap();
}

fn census(dir: &str) {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut total: u64 = 0;
    for (_name, data) in module_files(dir) {
        let pe = parse_pe(&data).expect("parse pe");
        let pd = parse_pdata(&pe, &data);
        for e in &pd.entries {
            if e.end_rva <= e.start_rva {
                continue;
            }
            let off = match pe.rva_to_offset(e.start_rva) {
                Some(o) => o,
                None => continue,
            };
            let end = (off + (e.end_rva - e.start_rva) as usize).min(data.len());
            if off >= end {
                continue;
            }
            for ins in disasm_arm(&data[off..end], pe.image_base + e.start_rva) {
                *counts.entry(ins.mnemonic).or_default() += 1;
                total += 1;
            }
        }
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(k, v)| format!("{}:{}", esc(k), v))
        .collect();
    println!("{{\"total\":{total},\"mn\":{{{}}}}}", parts.join(","));
}


fn fp(dir: &str) {
    let mut rows: Vec<String> = Vec::new();
    for (_name, data) in module_files(dir) {
        let pe = parse_pe(&data).expect("parse pe");
        let pd = parse_pdata(&pe, &data);
        for e in &pd.entries {
            if e.end_rva <= e.start_rva {
                rows.push("[null,0,null,0,null]".into());
                continue;
            }
            let off = match pe.rva_to_offset(e.start_rva) {
                Some(o) => o,
                None => { rows.push("[null,0,null,0,null]".into()); continue; }
            };
            let size = ((e.end_rva - e.start_rva) as usize).min(8192);
            let end = (off + size).min(data.len());
            let code = if off < end { &data[off..end] } else { &[][..] };
            let insns: Vec<owncode::TextInsn> = disasm_arm(code, pe.image_base + e.start_rva)
                .iter()
                .map(|ins| (ins.addr, ins.mnemonic.clone(),
                            wince_core::opstr::format_operands(ins), ins.size))
                .collect();
            let (h1, n1) = owncode::body_fingerprint(&insns);
            let (h2, n2) = owncode::body_fingerprint2(&insns);
            let dc = owncode::dispatcher_code(&insns);
            let j = |o: &Option<String>| match o { Some(v) => esc(v), None => "null".into() };
            let dcs = match dc { Some([a, b]) => format!("[{a},{b}]"), None => "null".into() };
            rows.push(format!("[{},{},{},{},{}]", j(&h1), n1, j(&h2), n2, dcs));
        }
    }
    println!("[{}]", rows.join(","));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some(
            "analyze" | "extract" | "infer" | "generate" | "verify"
            | "coverage" | "info" | "strip-nand",
        ) => {
            std::process::exit(wince_core::cli::main(&args[1..]));
        }
        Some("link") => link_cli(&args),
        Some("naming") => naming_cli(&args),
        Some("pseudo-one") => pseudo_one(&args),
        Some("dump") => dump(args.get(2).expect("dir")),
        Some("census") => census(args.get(2).expect("dir")),
        Some("trap") => trap(args.get(2).expect("dir"), args.get(3).expect("names")),
        Some("dyn") => dynreg(args.get(2).expect("dir"), args.get(3).expect("names")),
        Some("fp") => fp(args.get(2).expect("dir")),
        Some("own") => own(args.get(2).expect("dir")),
        Some("tr") => tr(args.get(2).expect("dir"), args.get(3).expect("names")),
        Some("rom") => rom(args.get(2).expect("image")),
        Some("proto") => proto(args.get(2).expect("inference.json")),
        Some("dispatch") => dispatch(
            args.get(2).expect("emmc"),
            args.get(3).expect("inference.json"),
            args.get(4).expect("pseudo detail"),
            args.get(5).expect("owncode out"),
        ),
        Some("round30") => round30(
            args.get(2).expect("emmc"),
            args.get(3).expect("inference.json"),
            args.get(4).expect("zeroarg evidence"),
        ),
        Some("fw") => fw(
            args.get(2).expect("emmc"),
            args.get(3).expect("inference.json"),
            args.get(4).expect("pseudo detail"),
            args.get(5).expect("owncode out"),
            args.get(6).expect("rules csv"),
            args.get(7).map(|s| s.as_str()).unwrap_or("fresh"),
        ),
        Some("modscan") => modscan(args.get(2).expect("emmc")),
        Some("psl-labels") => psl_labels(args.get(2).expect("emmc")),
        Some("reg-labels") => reg_labels(args.get(2).expect("emmc")),
        Some("s4-census") => s4_census(args.get(2).expect("emmc")),
        Some("label-census") => label_census(args.get(2).expect("emmc")),
        Some("disasm-va") => disasm_va_cli(&args),
        Some("stack-census") => stack_census(args.get(2).expect("emmc")),
        Some("disasm-export") => disasm_export(
            args.get(2).expect("emmc"),
            args.get(3).expect("module"),
            args.get(4).expect("name"),
        ),
        Some("analyze-harness") => analyze(args.get(2).expect("emmc")),
        Some("analyze-all") => analyze_all(args.get(2).expect("emmc")),
        Some("infer-sig") => infer_sig(args.get(2).expect("emmc")),
        Some("callsites") => callsites(args.get(2).expect("emmc")),
        Some("format-census") => format_census(args.get(2).expect("emmc")),
        Some("alloc-census") => alloc_census(args.get(2).expect("emmc")),
        Some("transfer-census") => {
            transfer_census(args.get(2).expect("emmc"))
        }
        Some("pair-prod-census") => {
            pair_prod_census(args.get(2).expect("emmc"))
        }
        Some("indirect-census") => {
            indirect_census(args.get(2).expect("emmc"))
        }
        Some("indirect-gate-census") => indirect_gate_census(
            args.get(2).expect("indirect.json"),
            args.get(3).expect("manifest.json"),
            args.get(4).expect("inference.json"),
        ),
        Some("bool-census") => bool_census(args.get(2).expect("emmc")),
        Some("stub") => stub(
            args.get(2).expect("emmc"),
            args.get(3).expect("inference.json"),
        ),
        Some("words") => {
            use std::io::BufRead;
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let line = line.unwrap();
                let w = u32::from_str_radix(line.trim(), 16).unwrap_or(0);
                let ins = wince_core::arm::decode_arm(w, 0x10000);
                println!(
                    "{}\t{}",
                    ins.mnemonic,
                    wince_core::opstr::format_operands(&ins)
                );
            }
        }
        _ => {
            // Unknown / missing subcommand: the product CLI's
            // argparse-style error (exit 2).
            std::process::exit(wince_core::cli::main(&args[1..]));
        }
    }
}

fn psl_labels(emmc: &str) {
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse emmc");
    let modules: Vec<(String, Vec<u8>)> = rom
        .modules
        .iter()
        .map(|m| (m.name.clone(), m.pe.clone()))
        .collect();
    let doc = wince_core::psl_labels::psl_labels_json(&modules);
    println!("{}", doc.to_compact());
}

fn label_census(emmc: &str) {
    let doc = wince_core::label_census::label_census_json(&rom_modules(emmc));
    println!("{}", doc.to_compact());
}

fn reg_labels(emmc: &str) {
    let doc = wince_core::reg_labels::reg_labels_json(&rom_modules(emmc));
    println!("{}", doc.to_compact());
}

fn s4_census(emmc: &str) {
    // ROM modules + shipped extras (incl. zero-export caller
    // modules), the same 185-module population as the kit.
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let doc = wince_core::s4_census::s4_census_json(&mods);
    println!("{}", doc.to_compact());
}

fn disasm_va_cli(args: &[String]) {
    let va = u32::from_str_radix(
        args.get(4).expect("va").trim_start_matches("0x"), 16).expect("va hex");
    let len = u32::from_str_radix(
        args.get(5).map(|s| s.as_str()).unwrap_or("400").trim_start_matches("0x"), 16)
        .expect("len hex");
    match wince_core::reg_labels::disasm_va(
        &rom_modules(args.get(2).expect("emmc")),
        args.get(3).expect("module"), va, len) {
        Some(text) => print!("{text}"),
        None => { eprintln!("module not found"); std::process::exit(1); }
    }
}

fn rom_modules(emmc: &str) -> Vec<(String, Vec<u8>)> {
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse emmc");
    rom.modules
        .iter()
        .map(|m| (m.name.clone(), m.pe.clone()))
        .collect()
}

fn stack_census(emmc: &str) {
    let doc = wince_core::psl_labels::stack_census_json(&rom_modules(emmc));
    println!("{}", doc.to_compact());
}

fn disasm_export(emmc: &str, module: &str, name: &str) {
    match wince_core::psl_labels::disasm_export(&rom_modules(emmc), module, name) {
        Some(text) => print!("{text}"),
        None => {
            eprintln!("export not found: {module} {name}");
            std::process::exit(1);
        }
    }
}

fn trap(dir: &str, names_path: &str) {
    let names: Vec<String> = std::fs::read_to_string(names_path)
        .expect("names")
        .lines()
        .map(|s| s.to_string())
        .collect();
    let files = module_files(dir);
    assert_eq!(files.len(), names.len());
    let modules: Vec<(String, Vec<u8>)> = names
        .into_iter()
        .zip(files.into_iter().map(|(_, d)| d))
        .collect();
    let drv = wince_core::trap::derive_trap_dispatch(&modules);
    let h = drv.handler.as_ref();
    let r = drv.resolver.as_ref();
    let l = drv.loader.as_ref();
    let hex = |v: u32| format!("\"0x{v:x}\"");
    let hexi = |v: i64| format!("\"0x{v:x}\"");
    let buckets: Vec<String> = drv.registered.keys().map(|k| k.to_string()).collect();
    let unreg: Vec<String> = drv
        .unregistered
        .iter()
        .map(|(va, sid, sig)| {
            format!(
                "{{\"va\":{},\"server_id\":{},\"sig\":{}}}",
                hex(*va),
                sid,
                esc(sig)
            )
        })
        .collect();
    let conflicts: Vec<String> = drv
        .conflicts
        .iter()
        .map(|c| {
            let mut s = format!("{{\"slot\":{},\"va\":{}", c.slot, hex(c.va));
            if let Some(o) = c.other_va {
                s += &format!(",\"other_va\":{}", hex(o));
            }
            if let Some(os) = &c.other_slots {
                s += &format!(
                    ",\"other_slots\":[{}]",
                    os.iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );
            }
            s += &format!(",\"reason\":{}}}", esc(c.reason));
            s
        })
        .collect();
    let invalid: Vec<String> = drv
        .invalid_rows
        .iter()
        .map(|(m, n, b, u)| {
            format!(
                "{{\"module\":{},\"name\":{},\"bucket\":{},\"u\":{}}}",
                esc(m),
                opt_str(n),
                b,
                u
            )
        })
        .collect();
    let mut pub_json = format!("{{\"applied\":{}", drv.applied);
    if let Some(reason) = &drv.reason {
        pub_json += &format!(",\"reason\":{}", esc(reason));
    }
    if let Some(h) = h {
        pub_json += &format!(
            ",\"handler_va\":{},\"trap_base\":{},\"trap_range\":{},\"index_off\":{},\"index_shift\":{}",
            hex(h.va), hex(h.base), hex(h.range), hex(h.index_off), h.shift
        );
    }
    if let Some(r) = r {
        pub_json += &format!(
            ",\"resolver_va\":{},\"u_mask\":{},\"bucket_mask\":{},\"bucket_shift\":{},\"server_id_off\":{},\"count_off\":{},\"ptrtable_va\":{}",
            hex(r.va), hexi(r.u_mask), hexi(r.bucket_mask), hexi(r.bucket_shift),
            hexi(r.server_id_off), hexi(r.count_off), hex(r.ptrtable_va)
        );
    }
    if let Some(l) = l {
        pub_json += &format!(
            ",\"loader_va\":{},\"info_off\":{},\"entry_shift\":{},\"argc_mask\":{}",
            hex(l.va),
            hexi(l.info_off),
            hexi(l.entry_shift),
            hexi(l.argc_mask)
        );
    }
    if let Some(v) = drv.helper_va {
        pub_json += &format!(
            ",\"helper_va\":{},\"tableB_off\":{},\"tableA_off\":{}",
            hex(v),
            hexi(drv.table_b_off.unwrap()),
            hexi(drv.table_a_off.unwrap())
        );
    }
    if drv.descriptors > 0 {
        pub_json += &format!(
            ",\"descriptors\":{},\"registered_buckets\":[{}],\"registration_conflicts\":[{}],\"unregistered_descriptors\":[{}]",
            drv.descriptors,
            buckets.join(","),
            conflicts.join(","),
            unreg.join(",")
        );
    }
    if !drv.rows.is_empty() || drv.census_valid + drv.census_invalid + drv.census_out_of_scope > 0 {
        pub_json += &format!(
            ",\"census_rows\":{},\"census_valid\":{},\"census_invalid\":{},\"census_out_of_scope\":{},\"invalid_rows\":[{}]",
            drv.rows.len(),
            drv.census_valid,
            drv.census_invalid,
            drv.census_out_of_scope,
            invalid.join(",")
        );
    }
    pub_json += "}";
    let rows: Vec<String> = drv
        .rows
        .iter()
        .map(|r| {
            format!(
                "{{\"module\":{},\"name\":{},\"trap\":{},\"t\":{},\"bucket\":{},\"u\":{},\"via\":{},\"slot\":{}}}",
                esc(&r.module),
                opt_str(&r.name),
                r.trap,
                r.t,
                r.bucket,
                r.u,
                esc(r.via),
                r.slot.map(|v| v.to_string()).unwrap_or("null".into())
            )
        })
        .collect();
    let registered: Vec<String> = drv
        .registered
        .iter()
        .map(|(k, d)| {
            format!(
                "\"{}\":{{\"va\":{},\"module\":{},\"sig\":{},\"server_id\":{},\"count\":{},\"tableA\":{},\"tableA_owner\":{},\"tableB\":{},\"tableB_owner\":{},\"info\":{},\"info_owner\":{}}}",
                k, d.va, esc(&d.module), esc(&d.sig), d.server_id, d.count, d.table_a,
                esc(&d.table_a_owner), d.table_b, esc(&d.table_b_owner), d.info,
                esc(&d.info_owner)
            )
        })
        .collect();
    println!(
        "{{\"pub\":{},\"rows\":[{}],\"registered\":{{{}}}}}",
        pub_json,
        rows.join(","),
        registered.join(",")
    );
}

fn dynreg(dir: &str, names_path: &str) {
    let names: Vec<String> = std::fs::read_to_string(names_path)
        .expect("names")
        .lines()
        .map(|s| s.to_string())
        .collect();
    let files = module_files(dir);
    let modules: Vec<(String, Vec<u8>)> = names
        .into_iter()
        .zip(files.into_iter().map(|(_, d)| d))
        .collect();
    let mods: Vec<wince_core::trap::Mod> = modules
        .into_iter()
        .filter_map(|(n, d)| wince_core::trap::Mod::new(n, d))
        .collect();
    let drv = wince_core::trap::derive_from_mods(&mods);
    let doc = wince_core::dynreg::derive_dynamic_registration(&mods, &drv);
    let hex = |v: u32| format!("\"0x{v:x}\"");
    let slots: Vec<String> = doc
        .slots
        .iter()
        .map(|(b, s)| {
            let entries: Vec<String> = s
                .entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"u\":{},\"impl_user\":{},\"impl_kernel\":{},\"info_e0\":{},\"info_e1\":{}}}",
                        e.u,
                        hex(e.impl_user),
                        hex(e.impl_kernel),
                        hex(e.info_e0),
                        hex(e.info_e1)
                    )
                })
                .collect();
            format!(
                "\"{}\":{{\"sig\":{},\"count\":{},\"module\":{},\"table_user_va\":{},\"table_kernel_va\":{},\"info_va\":{},\"entries\":[{}]}}",
                b,
                esc(&s.sig),
                s.count,
                esc(&s.module),
                hex(s.table_user_va),
                hex(s.table_kernel_va),
                hex(s.info_va),
                entries.join(",")
            )
        })
        .collect();
    let null_copy: Vec<String> = doc
        .null_copy_slots
        .iter()
        .map(|(b, v)| {
            let items: Vec<String> = v
                .iter()
                .map(|(sig, count, module)| {
                    format!(
                        "{{\"sig\":{},\"count\":{},\"module\":{},\"adoption\":\"none\",\"reason\":\"bit31 auto-assign registration (header-only descriptor copy); census rows are shared traps held by the round-27 gates\"}}",
                        esc(sig),
                        count,
                        esc(module)
                    )
                })
                .collect();
            format!("\"{}\":[{}]", b, items.join(","))
        })
        .collect();
    let derived: Vec<String> = doc.slots.keys().map(|k| k.to_string()).collect();
    let null_buckets: Vec<String> = doc.null_copy_slots.keys().map(|k| k.to_string()).collect();
    let conflicts: Vec<String> = doc
        .conflicts
        .iter()
        .map(|(b, n)| format!("{{\"bucket\":{},\"candidates\":{}}}", b, n))
        .collect();
    let rejected: Vec<String> = doc
        .rejected
        .iter()
        .map(|(b, r)| format!("{{\"bucket\":{},\"reason\":{}}}", b, esc(r)))
        .collect();
    println!(
        "{{\"format\":\"dynamic-registration-internal/1\",\"slots\":{{{}}},\"null_copy_slots\":{{{}}},\"derivation\":{{\"candidates\":{},\"derived_buckets\":[{}],\"null_copy_buckets\":[{}],\"conflicts\":[{}],\"rejected\":[{}]}}}}",
        slots.join(","),
        null_copy.join(","),
        doc.candidates,
        derived.join(","),
        null_buckets.join(","),
        conflicts.join(","),
        rejected.join(",")
    );
}

fn jopt_i64(v: Option<i64>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "null".into(),
    }
}
fn jopt_str(v: &Option<String>) -> String {
    match v {
        Some(x) => esc(x),
        None => "null".into(),
    }
}
fn jarr_u8(v: &[u8]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
}
fn jarr_i64(v: &[i64]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
}
fn jarr_str(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|x| esc(x)).collect::<Vec<_>>().join(","))
}
fn jcall_u8(v: &[(Option<i64>, Vec<u8>)]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|(t, rs)| format!("[{},{}]", jopt_i64(*t), jarr_u8(rs)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn owncode_json(oc: &wince_core::scan::OwnCode) -> String {
    let dispatch = match oc.dispatch_code {
        Some([a, b]) => format!("[{a},{b}]"),
        None => "null".into(),
    };
    let ict = format!(
        "[{}]",
        oc.indirect_call_targets
            .iter()
            .map(|(r, c, o)| format!(
                "[{},{},{}]",
                r.map(|x| x.to_string()).unwrap_or_else(|| "null".into()),
                jopt_i64(*c),
                o
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let cao = format!(
        "[{}]",
        oc.call_arg_origin
            .iter()
            .map(|(t, os)| format!(
                "[{},[{}]]",
                jopt_i64(*t),
                os.iter()
                    .map(|o| o.map(|x| x.to_string()).unwrap_or_else(|| "null".into()))
                    .collect::<Vec<_>>()
                    .join(",")
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let csab = format!(
        "[{}]",
        oc.call_synth_addr_bases
            .iter()
            .map(|(t, bs)| format!(
                "[{},[{}]]",
                jopt_i64(*t),
                bs.iter()
                    .map(|(r, b)| format!("[{r},{b}]"))
                    .collect::<Vec<_>>()
                    .join(",")
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let css = format!(
        "[{}]",
        oc.call_stack_stores
            .iter()
            .map(|(t, ss)| format!(
                "[{},[{}]]",
                jopt_i64(*t),
                ss.iter()
                    .map(|(slot, kind, detail)| format!(
                        "[{},{},{}]",
                        slot,
                        esc(kind),
                        jopt_i64(*detail)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let base = format!(
        concat!(
            "{{\"argc_reg\":{},\"argc_stack\":{},\"argc\":{},\"is_thunk\":{},",
            "\"thunk_kind\":{},\"returns_value\":{},\"returns_boolish\":{},",
            "\"returns_ptr\":{},\"saw_return\":{},\"frame_bytes\":{},",
            "\"n_insns\":{},\"body_hash\":{},\"body_n_insns\":{},",
            "\"body_hash2\":{},\"body_n_insns2\":{},\"dispatch_code\":{},",
            "\"arg_deref\":{},\"stack_ptr\":{},\"stack_sources\":{},",
            "\"rbw_regs\":{},\"is_tailcall_alias\":{},\"alias_target_va\":{},",
            "\"alias_target_rva\":{},\"alias_target_key\":{},",
            "\"alias_argc\":{},\"alias_argc_reg\":{},\"alias_argc_stack\":{},",
            "\"alias_target_rbw\":{},\"alias_returns_value\":{},",
            "\"alias_returns_boolish\":{},\"alias_returns_ptr\":{},",
            "\"alias_saw_return\":{},\"alias_arg_deref\":{},",
            "\"alias_stack_ptr\":{},\"is_stub\":{},\"wrapper_shape\":{},",
            "\"sealed_zero\":{},\"live_at_call\":{},\"indirect_call_live\":{},",
            "\"indirect_call_targets\":{},\"indirect_call_target_origins\":{},",
            "\"jumpthrough_call_live\":{},\"call_live\":{},",
            "\"call_const_regs\":{},\"call_synth_addr_regs\":{},",
            "\"call_arg_origin\":{},\"call_synth_addr_bases\":{},",
            "\"arg_deref_transfer\":{},\"arg_deref_subidx\":{},",
            "\"call_stack_stores\":{},\"tail_b_target_va\":{},",
            "\"tail_b_setup_const\":{},\"tail_b_setup_written\":{},",
            "\"call_targets\":{},\"unresolved_calls\":{},",
            "\"sealed_via_callee\":{},\"marshal_shape\":{},",
            "\"spill_addrtake_slots\":{},\"saw_tailcall\":{},",
            "\"passthrough_argc\":{},\"passthrough_target_rva\":{},",
            "\"passthrough_forwarded\":{},\"passthrough_consumed\":{},",
            "\"passthrough_calls\":{},\"internal_callee\":{},",
            "\"setup_tailcall\":{},\"returns_field\":{},\"jumpthrough_targets\":{},",
            "\"returns_count_field\":{},\"__extra__\":0}}"
        ),
        jopt_i64(oc.argc_reg),
        oc.argc_stack,
        jopt_i64(oc.argc),
        oc.is_thunk,
        esc(&oc.thunk_kind),
        oc.returns_value,
        oc.returns_boolish,
        oc.returns_ptr,
        oc.saw_return,
        oc.frame_bytes,
        oc.n_insns,
        jopt_str(&oc.body_hash),
        oc.body_n_insns,
        jopt_str(&oc.body_hash2),
        oc.body_n_insns2,
        dispatch,
        jarr_u8(&oc.arg_deref),
        jarr_i64(&oc.stack_ptr),
        jarr_str(&oc.stack_sources),
        jarr_u8(&oc.rbw_regs),
        oc.is_tailcall_alias,
        jopt_i64(oc.alias_target_va),
        jopt_i64(oc.alias_target_rva),
        jopt_str(&oc.alias_target_key),
        jopt_i64(oc.alias_argc),
        jopt_i64(oc.alias_argc_reg),
        jopt_i64(oc.alias_argc_stack),
        oc.alias_target_rbw.as_ref().map(|v| jarr_u8(v)).unwrap_or_else(|| "null".into()),
        oc.alias_returns_value.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        oc.alias_returns_boolish.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        oc.alias_returns_ptr.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        oc.alias_saw_return.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        oc.alias_arg_deref.as_ref().map(|v| jarr_u8(v)).unwrap_or_else(|| "null".into()),
        oc.alias_stack_ptr.as_ref().map(|v| jarr_i64(v)).unwrap_or_else(|| "null".into()),
        oc.is_stub,
        esc(&oc.wrapper_shape),
        oc.sealed_zero,
        jarr_u8(&oc.live_at_call),
        jarr_u8(&oc.indirect_call_live),
        ict,
        jarr_str(&oc.indirect_call_target_origins),
        jarr_u8(&oc.jumpthrough_call_live),
        jcall_u8(&oc.call_live),
        jcall_u8(&oc.call_const_regs),
        jcall_u8(&oc.call_synth_addr_regs),
        cao,
        csab,
        jarr_u8(&oc.arg_deref_transfer),
        jarr_u8(&oc.arg_deref_subidx),
        css,
        jopt_i64(oc.tail_b_target_va),
        jarr_u8(&oc.tail_b_setup_const),
        jarr_u8(&oc.tail_b_setup_written),
        jarr_i64(&oc.call_targets),
        oc.unresolved_calls,
        oc.sealed_via_callee,
        oc.marshal_shape,
        jarr_u8(&oc.spill_addrtake_slots),
        oc.saw_tailcall,
        jopt_i64(oc.passthrough_argc),
        jopt_i64(oc.passthrough_target_rva),
        oc.passthrough_forwarded.as_ref().map(|v| jarr_u8(v)).unwrap_or_else(|| "null".into()),
        oc.passthrough_consumed.as_ref().map(|v| jarr_u8(v)).unwrap_or_else(|| "null".into()),
        oc.passthrough_calls.as_ref().map(|cs| format!("[{}]", cs.iter().map(|(r, lv)| format!("[{},{}]", r, jarr_u8(lv))).collect::<Vec<_>>().join(","))).unwrap_or_else(|| "null".into()),
        oc.internal_callee.as_ref().map(|v| v.to_compact()).unwrap_or_else(|| "null".into()),
        oc.setup_tailcall.as_ref().map(|v| v.to_compact()).unwrap_or_else(|| "null".into()),
        oc.returns_field.map(|(a, b)| format!("[{a},{b}]")).unwrap_or_else(|| "null".into()),
        format!("[{}]", oc.jumpthrough_targets.iter().map(|(va,m,k)| format!("[{},{},{}]", va, esc(m), esc(k))).collect::<Vec<_>>().join(",")),
        oc.returns_count_field.map(|(a, b)| format!("[{a},{b}]")).unwrap_or_else(|| "null".into()),
    );
    let mut extra = String::new();
    if let Some(v) = oc.passthrough_direct { extra += &format!(",\"passthrough_direct\":{v}"); }
    if let Some(v) = oc.passthrough_single_caller { extra += &format!(",\"passthrough_single_caller\":{v}"); }
    if let Some(v) = oc.passthrough_gapped_direct { extra += &format!(",\"passthrough_gapped_direct\":{v}"); }
    if let Some(v) = oc.passthrough_shared_unanimous { extra += &format!(",\"passthrough_shared_unanimous\":{v}"); }
    if let Some(v) = oc.passthrough_shared_k { extra += &format!(",\"passthrough_shared_k\":{v}"); }
    base.replace(",\"__extra__\":0", &extra)
}

fn own(dir: &str) {
    let mut modules: Vec<String> = Vec::new();
    for (name, data) in module_files(dir) {
        let pe = parse_pe(&data).expect("parse pe");
        let pd = parse_pdata(&pe, &data);
        let mut starts: std::collections::BTreeSet<u32> = pd.starts().into_iter().collect();
        for e in &pe.exports {
            if e.forwarder.is_none() {
                starts.insert(e.rva & !1);
            }
        }
        if pe.entry_rva != 0 {
            starts.insert(pe.entry_rva & !1);
        }
        let starts: Vec<u32> = starts.into_iter().collect();
        let mut rows: Vec<String> = Vec::new();
        for (i, start) in starts.iter().enumerate() {
            let next = starts.get(i + 1).copied().unwrap_or(start + 4096);
            let (end, is_thumb) = pd.scan_bounds(*start, next);
            let oc = wince_core::scan::scan_function_owncode(&pe, &data, *start, end, is_thumb);
            rows.push(format!(
                "[{},{},{},{}]",
                start,
                end,
                is_thumb,
                owncode_json(&oc)
            ));
        }
        modules.push(format!(
            "{{\"file\":{},\"rows\":[{}]}}",
            esc(&name),
            rows.join(",")
        ));
    }
    println!("[{}]", modules.join(","));
}

fn tr(dir: &str, names_path: &str) {
    let names: Vec<String> = std::fs::read_to_string(names_path)
        .expect("names")
        .lines()
        .map(|s| s.to_string())
        .collect();
    let files = module_files(dir);
    assert_eq!(files.len(), names.len());
    let modules: Vec<(String, Vec<u8>)> = names
        .iter()
        .cloned()
        .zip(files.iter().map(|(_, d)| d.clone()))
        .collect();
    let images = wince_core::transfer::ImageSet::from_modules(modules);
    let mut clf = wince_core::transfer::Classifier::new(&images);
    let mut out_modules: Vec<String> = Vec::new();
    for (i, (file, data)) in files.iter().enumerate() {
        let pe = parse_pe(data).expect("parse pe");
        let key = names[i].to_lowercase();
        let mut rows: Vec<String> = Vec::new();
        for e in &pe.exports {
            if e.forwarder.is_some() {
                continue;
            }
            if std::env::var("TR_PROGRESS").is_ok() {
                eprintln!("{} {:#x} {:?}", names[i], e.rva, e.name);
            }
            let (verdicts, _reasons) = wince_core::transfer::classify_wrapper(
                &images,
                &mut clf,
                &key,
                e.rva as i64,
            );
            let mut items: Vec<String> = verdicts
                .iter()
                .map(|(k, v)| format!("{}:{}", esc(k), esc(v)))
                .collect();
            items.sort();
            let name = e
                .name
                .clone()
                .unwrap_or_else(|| format!("Ordinal_{}", e.ordinal));
            rows.push(format!(
                "[{},{},{{{}}}]",
                esc(&name),
                e.rva,
                items.join(",")
            ));
        }
        out_modules.push(format!(
            "{{\"file\":{},\"name\":{},\"rows\":[{}]}}",
            esc(file),
            esc(&names[i]),
            rows.join(",")
        ));
    }
    println!("[{}]", out_modules.join(","));
}


// --- SHA-256 (golden harness only: module/file byte identity) ---
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

/// Golden dump of parse_emmc: header, modules (with PE sha256),
/// files (with data sha256), copy table, extensions, model.
fn rom(path: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(path, None).expect("parse_emmc");
    if std::env::var("ROM_TIMING").is_ok() {
        eprintln!("parse_emmc {:.1}ms", t0.elapsed().as_secs_f64() * 1000.0);
    }
    let h = &rom.header;
    let header: Vec<String> = [
        h.dllfirst as u64, h.dlllast as u64, h.physfirst as u64, h.physlast as u64,
        h.nummods as u64, h.ram_start as u64, h.ram_free as u64, h.ram_end as u64,
        h.copy_entries as u64, h.copy_offset as u64, h.profile_len as u64,
        h.profile_offset as u64, h.numfiles as u64, h.kernel_flags as u64,
        h.fs_ram_percent as u64, h.drivglob_start as u64, h.drivglob_len as u64,
        h.cpu_type as u64, h.misc_flags as u64, h.extensions as u64,
        h.tracking_start as u64, h.tracking_len as u64, h.offset as u64,
        h.ptoc_va as u64,
    ]
    .iter()
    .map(|v| v.to_string())
    .collect();
    let copy: Vec<String> = rom
        .copy_table
        .iter()
        .map(|r| format!("[{},{},{},{}]", r[0], r[1], r[2], r[3]))
        .collect();
    let ext: Vec<String> = rom
        .extensions
        .iter()
        .map(|(t, n, d)| format!("[{},{},{},{}]", t, esc(n), d.len(), esc(&sha256_hex(d))))
        .collect();
    let modules: Vec<String> = rom
        .modules
        .iter()
        .map(|m| {
            let secs: Vec<String> = m
                .sections
                .iter()
                .map(|(n, rva, vsize, flags)| {
                    format!("[{},{},{},{}]", esc(n), rva, vsize, flags)
                })
                .collect();
            format!(
                "[{},{},{},{},{},{},{},{},{},{},{},[{}],{},{}]",
                esc(&m.name), m.toc_index, m.e32_va, m.o32_va, m.load_va,
                m.file_size, m.attributes, m.filetime, m.machine, m.image_base,
                m.entry_rva, secs.join(","), m.pe.len(), esc(&sha256_hex(&m.pe))
            )
        })
        .collect();
    let files: Vec<String> = rom
        .files
        .iter()
        .map(|f| {
            format!(
                "[{},{},{},{},{},{},{},{},{},{}]",
                f.index, esc(&f.name), f.attributes, f.filetime, f.real_size,
                f.comp_size, f.load_va, f.compressed, f.data.len(),
                esc(&sha256_hex(&f.data))
            )
        })
        .collect();
    let container = match &rom.container {
        Some((c, n)) => c.summary_json(Some(*n)),
        None => "null".into(),
    };
    println!(
        "{{\"container\":{},\"copy_table\":[{}],\"extensions\":[{}],\"files\":[{}],\
         \"header\":[{}],\"load_base\":{},\"model\":{},\"modules\":[{}],\
         \"romhdr_offset\":{},\"xip_file_offset\":{}}}",
        container,
        copy.join(","),
        ext.join(","),
        files.join(","),
        header.join(","),
        rom.load_base,
        esc(&rom.model),
        modules.join(","),
        rom.romhdr_offset,
        rom.xip_file_offset,
    );
}


/// Golden dump: parse_prototype over every entry of an
/// inference.json, plus usable/total counts.
fn proto(path: &str) {
    let text = std::fs::read_to_string(path).expect("read inference");
    let v = wince_core::model::Json::parse(&text).expect("parse json");
    let results = wince_core::model::Results::from_json(&v);
    eprintln!(
        "modules={} total={} usable={}",
        results.modules.len(),
        results.total(),
        results.usable_count()
    );
    let mut rows: Vec<String> = Vec::new();
    for (module, entries) in &results.modules {
        for (key, entry) in entries {
            let p = entry.prototype().unwrap_or("");
            let (ret, types, argc) =
                wince_core::model::parse_prototype(p.trim_end_matches(';'));
            rows.push(format!(
                "[{},{},{},[{}],{}]",
                esc(module),
                esc(key),
                ret.as_deref().map(esc).unwrap_or_else(|| "null".into()),
                types.iter().map(|t| esc(t)).collect::<Vec<_>>().join(","),
                argc.map(|a| a.to_string()).unwrap_or_else(|| "null".into()),
            ));
        }
    }
    println!("[{}]", rows.join(","));
}


/// Differential harness: apply_stub_impl over ROM modules +
/// a results file; dump changes/held/summary/results.
fn stub(emmc: &str, inference: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mods: Vec<wince_core::trap::Mod> = rom
        .modules
        .into_iter()
        .filter_map(|m| wince_core::trap::Mod::new(m.name, m.pe))
        .collect();
    let text = std::fs::read_to_string(inference).expect("read inference");
    let v = wince_core::model::Json::parse(&text).expect("parse json");
    let mut results = wince_core::model::Results::from_json(&v);
    let (changes, held, summary) = wince_core::stub_impl::apply_stub_impl(&mut results, &mods);
    eprintln!("stub layer {:.1}ms", t0.elapsed().as_secs_f64() * 1000.0);
    println!(
        "{{\"changes\":{},\"held\":{},\"summary\":{},\"results\":{}}}",
        wince_core::model::Json::Arr(changes).to_compact(),
        wince_core::model::Json::Arr(held).to_compact(),
        summary.to_compact(),
        results.to_json().to_compact(),
    );
}


/// Differential harness: apply_round30_shared_trap.
fn round30(emmc: &str, inference: &str, evidence_path: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mods: Vec<wince_core::trap::Mod> = rom
        .modules
        .into_iter()
        .filter_map(|m| wince_core::trap::Mod::new(m.name, m.pe))
        .collect();
    let text = std::fs::read_to_string(inference).expect("read inference");
    let v = wince_core::model::Json::parse(&text).expect("parse json");
    let mut results = wince_core::model::Results::from_json(&v);
    let evidence = std::fs::read_to_string(evidence_path)
        .map_err(|e| e.to_string())
        .and_then(|t| wince_core::round30::load_zeroarg_evidence(&t));
    let (wc, wh, zc, zh, summary) = wince_core::round30::apply_round30_shared_trap(
        &mut results,
        &mods,
        true,
        true,
        &evidence,
    );
    eprintln!("round30 layer {:.1}ms", t0.elapsed().as_secs_f64() * 1000.0);
    println!(
        "{{\"wrapper_changes\":{},\"wrapper_held\":{},\"zeroarg_changes\":{},\
         \"zeroarg_held\":{},\"summary\":{},\"results\":{}}}",
        wince_core::model::Json::Arr(wc).to_compact(),
        wince_core::model::Json::Arr(wh).to_compact(),
        wince_core::model::Json::Arr(zc).to_compact(),
        wince_core::model::Json::Arr(zh).to_compact(),
        summary.to_compact(),
        results.to_json().to_compact(),
    );
}


/// Build the analyses owncode map (module_lower, export) by
/// scanning every export body, as analyze_module does.
fn build_owncode_map(
    mods: &[wince_core::trap::Mod],
) -> wince_core::dispatch::OwncodeMap {
    let mut map = wince_core::dispatch::OwncodeMap::new();
    for m in mods {
        let pd = wince_core::pdata::parse_pdata(&m.pe, &m.data);
        let mut starts: std::collections::BTreeSet<u32> =
            pd.starts().into_iter().collect();
        for e in &m.pe.exports {
            if e.forwarder.is_none() {
                starts.insert(e.rva & !1);
            }
        }
        if m.pe.entry_rva != 0 {
            starts.insert(m.pe.entry_rva & !1);
        }
        let starts: Vec<u32> = starts.into_iter().collect();
        for e in &m.pe.exports {
            let name = match &e.name {
                Some(n) => n.clone(),
                None => continue,
            };
            if e.forwarder.is_some() {
                continue;
            }
            let start = e.rva & !1;
            let idx = starts.binary_search(&start).unwrap_or(0);
            let next = starts.get(idx + 1).copied().unwrap_or(start + 4096);
            let (end, is_thumb) = pd.scan_bounds(start, next);
            let oc = wince_core::scan::scan_function_owncode(
                &m.pe, &m.data, start, end, is_thumb,
            );
            map.insert((m.name.to_lowercase(), name), oc);
        }
    }
    map
}

/// Differential harness: the four dispatch_argc rules, each on a
/// fresh copy of the input results. Also dumps the owncode map
/// (JSON) so the Python side runs on identical analyses.
fn dispatch(emmc: &str, inference: &str, detail_path: &str, owncode_out: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mods: Vec<wince_core::trap::Mod> = rom
        .modules
        .into_iter()
        .filter_map(|m| wince_core::trap::Mod::new(m.name, m.pe))
        .collect();
    let owncode = build_owncode_map(&mods);
    eprintln!(
        "owncode map {} entries {:.1}ms",
        owncode.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    // Dump owncode for the Python differential.
    let mut rows: Vec<String> = Vec::new();
    let mut keys: Vec<&(String, String)> = owncode.keys().collect();
    keys.sort();
    for k in keys {
        rows.push(format!(
            "[{},{},{}]",
            esc(&k.0),
            esc(&k.1),
            owncode_json(&owncode[k])
        ));
    }
    std::fs::write(owncode_out, format!("[{}]", rows.join(","))).expect("write owncode");

    let text = std::fs::read_to_string(inference).expect("read inference");
    let v = wince_core::model::Json::parse(&text).expect("parse json");
    let base = wince_core::model::Results::from_json(&v);
    let detail_text = std::fs::read_to_string(detail_path).expect("read detail");
    let detail_v = wince_core::model::Json::parse(&detail_text).expect("parse detail");
    let detail: Vec<wince_core::model::Json> = match &detail_v {
        wince_core::model::Json::Arr(items) => items.clone(),
        wince_core::model::Json::Obj(_) => match detail_v.get("rows") {
            Some(wince_core::model::Json::Arr(items)) => items.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };

    let run = |f: &dyn Fn(
        &mut wince_core::model::Results,
    ) -> (Vec<wince_core::model::Json>, Vec<wince_core::model::Json>, wince_core::model::Json)| {
        let mut results = base.clone();
        let (c, h, s) = f(&mut results);
        format!(
            "{{\"changes\":{},\"held\":{},\"summary\":{},\"results\":{}}}",
            wince_core::model::Json::Arr(c).to_compact(),
            wince_core::model::Json::Arr(h).to_compact(),
            s.to_compact(),
            results.to_json().to_compact(),
        )
    };
    let info_zero = run(&|r| wince_core::dispatch::apply_dispatch_info_zero(r, &mods));
    let forwarded =
        run(&|r| wince_core::dispatch::apply_forwarded_identity(r, &owncode, &mods));
    let vtable = run(&|r| wince_core::dispatch::apply_vtable_slot_arity(r, &owncode, &mods));
    let pseudo_zero =
        run(&|r| wince_core::dispatch::apply_pseudo_zero_correction(r, &owncode, &detail));
    eprintln!("dispatch total {:.1}ms", t0.elapsed().as_secs_f64() * 1000.0);
    println!(
        "{{\"info_zero\":{},\"forwarded\":{},\"vtable\":{},\"pseudo_zero\":{}}}",
        info_zero, forwarded, vtable, pseudo_zero
    );
}


/// Differential harness: final-witness rules by name, each on a
/// fresh copy of the input results (mode=fresh) or chained in
/// order (mode=seq). Callsites empty, ghidra_argc None on both
/// sides; owncode dumped for the Python differential.
fn fw(emmc: &str, inference: &str, detail_path: &str, owncode_out: &str, rules_csv: &str, mode: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mods: Vec<wince_core::trap::Mod> = rom
        .modules
        .into_iter()
        .filter_map(|m| wince_core::trap::Mod::new(m.name, m.pe))
        .collect();
    let owncode = build_owncode_map(&mods);
    eprintln!("owncode map {} entries {:.1}ms", owncode.len(), t0.elapsed().as_secs_f64()*1000.0);
    let mut rows: Vec<String> = Vec::new();
    let mut keys: Vec<&(String,String)> = owncode.keys().collect(); keys.sort();
    for k in keys { rows.push(format!("[{},{},{}]", esc(&k.0), esc(&k.1), owncode_json(&owncode[k]))); }
    std::fs::write(owncode_out, format!("[{}]", rows.join(","))).expect("write owncode");
    let text = std::fs::read_to_string(inference).expect("read inference");
    let v = wince_core::model::Json::parse(&text).expect("parse json");
    let base = wince_core::model::Results::from_json(&v);
    let detail_text = std::fs::read_to_string(detail_path).expect("read detail");
    let detail_v = wince_core::model::Json::parse(&detail_text).expect("parse detail");
    let detail: Vec<wince_core::model::Json> = match &detail_v {
        wince_core::model::Json::Arr(items) => items.clone(),
        wince_core::model::Json::Obj(_) => match detail_v.get("rows") {
            Some(wince_core::model::Json::Arr(items)) => items.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let callsites: Vec<wince_core::final_witness::CallSite> = Vec::new();
    let loso_mask = wince_core::loso::Mask::new();
    let inputs = wince_core::final_witness::FwInputs {
        owncode: &owncode,
        callsites: &callsites,
        pseudo_detail: &detail,
        ghidra_argc: None,
        mods: &mods,
        ce_version: Some((6, 0)),
        loso_mask: &loso_mask,
    };
    type RuleFn = fn(&mut wince_core::model::Results, &wince_core::final_witness::FwInputs)
        -> wince_core::final_witness::RuleOut;
    let lookup = |name: &str| -> RuleFn {
        use wince_core::final_witness as fw_;
        match name {
            "placeholder_noargc_sealed" => fw_::apply_placeholder_noargc_sealed,
            "stream_family_corroboration" => fw_::apply_stream_family_corroboration,
            "twin_tailcall_transfer" => fw_::apply_twin_tailcall_transfer,
            "same_name_donor" | "same_name_donor_2" => fw_::apply_same_name_donor_transfer,
            "sealed_sites_extension" => fw_::apply_sealed_sites_extension,
            "pseudo_top_consumption" => fw_::apply_pseudo_top_consumption,
            "pseudo_top_consumption_2pos" => fw_::apply_pseudo_top_consumption_2pos,
            "pseudo_top_consumption_diverge" => fw_::apply_pseudo_top_consumption_diverge,
            "pseudo_top_consumption_cycle" => fw_::apply_pseudo_top_consumption_cycle,
            "static_stack_top_pseudo" => fw_::apply_static_stack_top_pseudo,
            "filed0_pseudo_noargc" => fw_::apply_filed0_pseudo_noargc,
            "placeholder_pseudo_noargc" => fw_::apply_placeholder_pseudo_noargc,
            "sibling_aggregate_callsites" => fw_::apply_sibling_aggregate_callsites,
            "filed_correction_donor" => fw_::apply_filed_correction_donor,
            "stream_verbset_corroboration" => fw_::apply_stream_verbset_corroboration,
            "placeholder_body_witness_noargc" => fw_::apply_placeholder_body_witness_noargc,
            "sealed_sites_second_witness" => fw_::apply_sealed_sites_second_witness,
            "pseudo_exact_consumption_diverge" => fw_::apply_pseudo_exact_consumption_diverge,
            "static_stack_top_pseudo_2pos" => fw_::apply_static_stack_top_pseudo_2pos,
            "twin_trap_forward_aggregate" => fw_::apply_twin_trap_forward_aggregate,
            "tailcall_alias_pseudo" => fw_::apply_tailcall_alias_pseudo,
            "stream_contract_independent_filed" => fw_::apply_stream_contract_independent_filed,
            "twin_forward_aggregate_mixed" => fw_::apply_twin_forward_aggregate_mixed,
            "tailcall_alias_import_transfer" => fw_::apply_tailcall_alias_import_transfer,
            "setup_tailcall_target_witness" => fw_::apply_setup_tailcall_target_witness,
            "split_internal_callee_pseudo" => fw_::apply_split_internal_callee_pseudo,
            "stub_jumpthrough_import_transfer" => fw_::apply_stub_jumpthrough_import_transfer,
            "placeholder_targeted_ghidra_zero" => fw_::apply_placeholder_targeted_ghidra_zero,
            "forwarding_family_donor" => fw_::apply_forwarding_family_donor,
            "jump_entry_alias" => fw_::apply_jump_entry_alias,
            "alias_target_zero" => fw_::apply_alias_target_zero,
            "placeholder_cycle_ghidra_zero" => fw_::apply_placeholder_cycle_ghidra_zero,
            "gpa_slot_callsite" => fw_::apply_gpa_slot_callsite,
            "ensemble_witness" => fw_::apply_ensemble_witness,
            "aw_pair_donor" => fw_::apply_aw_pair_donor,
            "stub_variadic" => fw_::apply_stub_variadic,
            other => panic!("unknown fw rule {other}"),
        }
    };
    let mut out: Vec<String> = Vec::new();
    let mut seq_results = base.clone();
    for name in rules_csv.split(',') {
        let f = lookup(name);
        let mut results = if mode == "seq" { seq_results.clone() } else { base.clone() };
        let t1 = std::time::Instant::now();
        let (c, h, s) = f(&mut results, &inputs);
        eprintln!("fw {name} changes={} held={} {:.1}ms", c.len(), h.len(), t1.elapsed().as_secs_f64()*1000.0);
        if mode == "seq" { seq_results = results.clone(); }
        out.push(format!(
            "{}:{{\"changes\":{},\"held\":{},\"summary\":{},\"results\":{}}}",
            esc(name),
            wince_core::model::Json::Arr(c).to_compact(),
            wince_core::model::Json::Arr(h).to_compact(),
            s.to_compact(),
            results.to_json().to_compact(),
        ));
    }
    eprintln!("fw total {:.1}ms", t0.elapsed().as_secs_f64()*1000.0);
    println!("{{{}}}", out.join(","));
}


fn callsites(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mut mods: Vec<(String, Vec<u8>, wince_core::pe::PEFile)> = Vec::new();
    for m in rom.modules {
        if let Ok(pe) = parse_pe(&m.pe) {
            mods.push((m.name, m.pe, pe));
        }
    }
    let gmap = wince_core::callsites::global_va_map(
        &mods.iter().map(|(n, _, pe)| (n.clone(), pe.clone())).collect::<Vec<_>>(),
    );
    let mut total = 0usize;
    let mut out: Vec<String> = Vec::new();
    for (name, data, pe) in &mods {
        let (exports_by_rva, func_starts, iat) =
            wince_core::callsites::module_inputs(pe, data);
        let sites = wince_core::callsites::scan_callsites(
            pe, data, &name.to_lowercase(), &exports_by_rva, &iat, &func_starts, &gmap,
        );
        total += sites.len();
        let counts = |m: &std::collections::BTreeMap<i64, std::collections::BTreeMap<String, i64>>| {
            let parts: Vec<String> = m.iter().map(|(k, v)| {
                let inner: Vec<String> = v.iter().map(|(h, n)| format!("{}:{}", esc(h), n)).collect();
                format!("{}:{{{}}}", esc(&k.to_string()), inner.join(","))
            }).collect();
            format!("{{{}}}", parts.join(","))
        };
        let rows: Vec<String> = sites.iter().map(|cs| {
            let strong: Vec<String> = cs.arg_strong.iter().map(|(k, v)| {
                let inner: Vec<String> = v.iter().map(|h| esc(h)).collect();
                format!("{}:[{}]", esc(&k.to_string()), inner.join(","))
            }).collect();
            format!(
                "{{\"target_dll\":{},\"target_key\":{},\"argc\":{},\"arg_types\":{},\"arg_strong\":{{{}}},\"arg_consts\":{},\"retval_checked_null\":{},\"retval_used_ptr\":{},\"retval_stored\":{},\"retval_returned\":{},\"retval_ignored\":{},\"strings\":{}}}",
                esc(&cs.target_dll), esc(&cs.target_key),
                cs.argc.map(|a| a.to_string()).unwrap_or("null".into()),
                counts(&cs.arg_types), strong.join(","), counts(&cs.arg_consts),
                cs.retval_checked_null, cs.retval_used_ptr, cs.retval_stored,
                cs.retval_returned, cs.retval_ignored, cs.strings,
            )
        }).collect();
        out.push(format!("{}:[{}]", esc(&name.to_lowercase()), rows.join(",")));
    }
    eprintln!("callsites {} modules {} sites {:.1}ms", mods.len(), total, t0.elapsed().as_secs_f64()*1000.0);
    println!("{{{}}}", out.join(","));
}


/// Transfer width census harness (cycle 113, P76): every export
/// in the production module set (ROM + shipped extras, as
/// alloc_census) with its direct width shape / cfg facts, the
/// record-only transfer width facts from the analyze_module
/// fixpoint, its internal call edges (target VA + argument
/// origin map), and its CFG return-passthrough target VAs.
/// Record only; no type decision reads this.
fn transfer_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, _ce) =
        wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let strs = |v: &[String]| -> String {
        v.iter().map(|s| esc(s)).collect::<Vec<_>>().join(",")
    };
    let mut rows: Vec<String> = Vec::new();
    let mut n_modules = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let analysis =
            match wince_core::analyze_module::analyze_module(name, data, &gmap)
            {
                Ok(a) => a,
                Err(_) => continue,
            };
        let pd = parse_pdata(&pe, data);
        let mlow = name.to_lowercase();
        for e in &analysis.exports {
            let oc = analysis.owncode_get(&e.key);
            let (width_shape, cfg_width, transfer_width, wrapper_shape) =
                match oc {
                    Some(oc) => (
                        strs(&oc.width_shape),
                        strs(&oc.cfg_width),
                        strs(&oc.transfer_width),
                        oc.wrapper_shape.clone(),
                    ),
                    None => (String::new(), String::new(), String::new(), String::new()),
                };
            let edges: Vec<String> = oc
                .map(|oc| {
                    oc.call_arg_origin
                        .iter()
                        .filter_map(|(tgt, origin)| {
                            let tgt = (*tgt)?;
                            let org: Vec<String> = origin
                                .iter()
                                .map(|o| match o {
                                    Some(v) => v.to_string(),
                                    None => "null".into(),
                                })
                                .collect();
                            Some(format!(
                                "{{\"target_va\":{},\"origin\":[{}]}}",
                                tgt,
                                org.join(",")
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            // Return-passthrough targets of the export body
            // itself (general denominator, not only
            // width-relevant edges).
            let start = (e.rva & !1) as i64;
            let is_thumb = e.rva & 1 == 1;
            let mut pass: Vec<String> = Vec::new();
            if e.forwarder.is_none() && !is_thumb {
                let end = match pd.by_start.get(&(start as u32)) {
                    Some(p) if p.has_exact_end() => p.end_rva as i64,
                    _ => start + 4096,
                };
                let size = (end - start).min(8192);
                if size > 0 {
                    if let Some(off) = pe.rva_to_offset(start as u32) {
                        if off < data.len() {
                            let code = &data
                                [off..(off + size as usize).min(data.len())];
                            let decoded = disasm_arm(
                                code,
                                pe.image_base.wrapping_add(start as u32),
                            );
                            pass = wince_core::cfg_width::ret_passthrough_targets(
                                &decoded, false,
                            )
                            .iter()
                            .map(|v| v.to_string())
                            .collect();
                        }
                    }
                }
            }
            let arg_deref_transfer: Vec<String> = oc
                .map(|oc| {
                    oc.arg_deref_transfer
                        .iter()
                        .map(|v| v.to_string())
                        .collect()
                })
                .unwrap_or_default();
            rows.push(format!(
                "{{\"module\":{},\"key\":{},\"ordinal\":{},\"rva\":{},\
                 \"forwarder\":{},\"image_base\":{},\"wrapper_shape\":{},\
                 \"width_shape\":[{}],\"cfg_width\":[{}],\
                 \"transfer_width\":[{}],\"edges\":[{}],\
                 \"ret_pass_targets\":[{}],\"arg_deref_transfer\":[{}]}}",
                esc(&mlow),
                esc(&e.key),
                e.ordinal,
                e.rva,
                opt_str(&e.forwarder),
                pe.image_base,
                esc(&wrapper_shape),
                width_shape,
                cfg_width,
                transfer_width,
                edges.join(","),
                pass.join(","),
                arg_deref_transfer.join(","),
            ));
        }
    }
    eprintln!(
        "transfer-census {} modules {} rows {:.1}ms",
        n_modules,
        rows.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "{{\"modules\":{},\"rows\":[{}]}}",
        n_modules,
        rows.join(",")
    );
}

/// Indirect-transfer attribution census harness (cycle 119):
/// every export in the production module set (ROM + shipped
/// extras, as transfer_census) with its record-only call-edge
/// records, resolved edge classes, indirect-transfer facts
/// (terminal dll|key identity + forwarded position + hops) and
/// the body evidence fragments the census joins against the
/// terminal declaration.  Record only; no type decision reads
/// this.
fn indirect_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, _ce) =
        wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let strs = |v: &[String]| -> String {
        v.iter().map(|s| esc(s)).collect::<Vec<_>>().join(",")
    };
    let nums = |v: &[i64]| -> String {
        v.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
    };
    let u8s = |v: &[u8]| -> String {
        v.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
    };
    let mut rows: Vec<String> = Vec::new();
    let mut n_modules = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let analysis =
            match wince_core::analyze_module::analyze_module(name, data, &gmap)
            {
                Ok(a) => a,
                Err(_) => continue,
            };
        let mlow = name.to_lowercase();
        for e in &analysis.exports {
            let oc = analysis.owncode_get(&e.key);
            let (edges, origins) = match oc {
                Some(oc) => {
                    let origins: Vec<String> = oc
                        .call_arg_origin
                        .iter()
                        .map(|(tgt, origin)| {
                            let org: Vec<String> = origin
                                .iter()
                                .map(|o| match o {
                                    Some(v) => v.to_string(),
                                    None => "null".into(),
                                })
                                .collect();
                            format!(
                                "{{\"target_va\":{},\"origin\":[{}]}}",
                                tgt.map(|v| v.to_string())
                                    .unwrap_or_else(|| "null".into()),
                                org.join(",")
                            )
                        })
                        .collect();
                    (origins.len(), origins)
                }
                None => (0, Vec::new()),
            };
            let _ = edges;
            rows.push(format!(
                "{{\"module\":{},\"key\":{},\"ordinal\":{},\"rva\":{},\
                 \"forwarder\":{},\"image_base\":{},\
                 \"wrapper_shape\":{},\"is_thunk\":{},\
                 \"is_tailcall_alias\":{},\"argc\":{},\
                 \"arg_deref\":[{}],\"arg_deref_transfer\":[{}],\
                 \"arg_deref_detail\":[{}],\
                 \"arg_deref_x_detail\":[{}],\
                 \"arg_deref_derived_detail\":[{}],\
                 \"arg_deref_derived_rebase\":[{}],\
                 \"arg_deref_loop_detail\":[{}],\
                 \"arg_deref_detail_transfer\":[{}],\
                 \"arg_deref_subidx\":[{}],\
                 \"arg_arith\":[{}],\"arg_test0\":[{}],\
                 \"arg_call\":[{}],\"arg_arith_detail\":[{}],\
                 \"returns_value\":{},\"returns_boolish\":{},\
                 \"returns_ptr\":{},\"returns_arg0\":{},\
                 \"call_edge_record\":[{}],\
                 \"call_edge_resolved\":[{}],\
                 \"indirect_transfer\":[{}],\
                 \"call_arg_origin_reason\":[{}],\
                 \"call_arg_origin_ext\":[{}],\
                 \"arg_deref_detail_transfer_ext\":[{}],\
                 \"call_arg_origin\":[{}]}}",
                esc(&mlow),
                esc(&e.key),
                e.ordinal,
                e.rva,
                opt_str(&e.forwarder),
                pe.image_base,
                esc(oc.map(|o| o.wrapper_shape.as_str()).unwrap_or("")),
                oc.map(|o| o.is_thunk).unwrap_or(false),
                oc.map(|o| o.is_tailcall_alias).unwrap_or(false),
                oc.and_then(|o| o.argc)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into()),
                oc.map(|o| u8s(&o.arg_deref)).unwrap_or_default(),
                oc.map(|o| u8s(&o.arg_deref_transfer))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_detail))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_x_detail))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_derived_detail))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_derived_rebase))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_loop_detail))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_detail_transfer))
                    .unwrap_or_default(),
                oc.map(|o| u8s(&o.arg_deref_subidx))
                    .unwrap_or_default(),
                oc.map(|o| nums(&o.arg_arith)).unwrap_or_default(),
                oc.map(|o| nums(&o.arg_test0)).unwrap_or_default(),
                oc.map(|o| nums(&o.arg_call)).unwrap_or_default(),
                oc.map(|o| strs(&o.arg_arith_detail))
                    .unwrap_or_default(),
                oc.map(|o| o.returns_value).unwrap_or(false),
                oc.map(|o| o.returns_boolish).unwrap_or(false),
                oc.map(|o| o.returns_ptr).unwrap_or(false),
                oc.map(|o| o.returns_arg0).unwrap_or(false),
                oc.map(|o| strs(&o.call_edge_record))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.call_edge_resolved))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.indirect_transfer))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.call_arg_origin_reason))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.call_arg_origin_ext))
                    .unwrap_or_default(),
                oc.map(|o| strs(&o.arg_deref_detail_transfer_ext))
                    .unwrap_or_default(),
                origins.join(","),
            ));
        }
    }
    eprintln!(
        "indirect-census {} modules {} rows {:.1}ms",
        n_modules,
        rows.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "{{\"modules\":{},\"rows\":[{}]}}",
        n_modules,
        rows.join(",")
    );
}


/// Indirect-transfer gate census harness (cycle 121): evaluate
/// the engine-side gate predicate
/// (infer::indirect_transfer_gate_positions) over the whole
/// declaration population from the same primary inputs the
/// Python census uses (indirect-census rows, kit manifest,
/// inference sig_evidence), so the two implementations can be
/// checked for exact set equivalence.  Terminal resolution is
/// ordinal-first; name imports (fact ord=-1) resolve against
/// the export table (manifest def_name -> ordinal).  Record
/// only; no type decision reads this.
fn indirect_gate_census(indirect_path: &str, manifest_path: &str, inference_path: &str) {
    use std::collections::{BTreeSet, HashMap};
    use wince_core::infer::{indirect_transfer_gate_positions, IndirectTerminal};
    use wince_core::model::Json;
    let load = |p: &str| -> Json {
        let text = std::fs::read_to_string(p).expect("read input");
        Json::parse(&text).expect("parse input")
    };
    let norm = |m: &str| -> String {
        m.replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(m)
            .to_lowercase()
    };
    let har = load(indirect_path);
    let man = load(manifest_path);
    let inf = load(inference_path);
    let ints = |v: Option<&Json>| -> BTreeSet<i64> {
        v.and_then(|x| x.as_arr())
            .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
            .unwrap_or_default()
    };
    let strs = |v: Option<&Json>| -> Vec<String> {
        v.and_then(|x| x.as_arr())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    // Terminal fragments by (module, ordinal) and (module, key),
    // plus each declaration's facts by (module, ordinal).
    let mut term_by_ord: HashMap<(String, i64), IndirectTerminal> = HashMap::new();
    let mut term_by_key: HashMap<(String, String), IndirectTerminal> = HashMap::new();
    let mut facts_by_decl: HashMap<(String, i64), Vec<String>> = HashMap::new();
    for r in har.get("rows").and_then(|x| x.as_arr()).unwrap_or(&[]) {
        let module = norm(r.get("module").and_then(|x| x.as_str()).unwrap_or(""));
        let ordinal = r.get("ordinal").and_then(|x| x.as_i64()).unwrap_or(-1);
        let key = r
            .get("key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let term = IndirectTerminal {
            arg_deref: ints(r.get("arg_deref")),
            arg_deref_transfer: ints(r.get("arg_deref_transfer")),
            arg_deref_subidx: ints(r.get("arg_deref_subidx")),
            arg_arith: ints(r.get("arg_arith")),
        };
        term_by_ord.insert((module.clone(), ordinal), term.clone());
        term_by_key.entry((module.clone(), key)).or_insert(term);
        facts_by_decl.insert(
            (module, ordinal),
            strs(r.get("indirect_transfer")),
        );
    }
    // Export-table name -> ordinal per module (manifest), for
    // resolving name-import terminals and counting coverage.
    let decls = man
        .get("export_prototypes")
        .and_then(|x| x.as_arr())
        .unwrap_or(&[]);
    let mut ord_by_name: HashMap<(String, String), i64> = HashMap::new();
    for d in decls {
        let module = norm(d.get("module").and_then(|x| x.as_str()).unwrap_or(""));
        let name = d
            .get("def_name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let ordinal = d.get("ordinal").and_then(|x| x.as_i64()).unwrap_or(-1);
        ord_by_name.entry((module, name)).or_insert(ordinal);
    }
    // sig_evidence by (module, def_name).
    let mut evidence_by_decl: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (module, entries) in inf.fields() {
        for (name, entry) in entries.fields() {
            evidence_by_decl.insert(
                (norm(module), name.clone()),
                strs(entry.get("sig_evidence")),
            );
        }
    }
    let (mut facts, mut ord_iat, mut ord_name, mut ord_resolved, mut unresolved) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    for fs in facts_by_decl.values() {
        for f in fs {
            let parts: Vec<&str> = f.split('|').collect();
            if parts.len() != 7 {
                continue;
            }
            facts += 1;
            let ord: i64 = parts[2].parse().unwrap_or(-1);
            if ord >= 0 {
                ord_iat += 1;
                if !term_by_ord.contains_key(&(norm(parts[0]), ord)) {
                    unresolved += 1;
                }
            } else {
                ord_name += 1;
                if ord_by_name.contains_key(&(norm(parts[0]), parts[1].to_string())) {
                    ord_resolved += 1;
                } else {
                    unresolved += 1;
                }
            }
        }
    }
    let terminal = |dll: &str, key: &str, ord: i64| -> Option<IndirectTerminal> {
        if ord >= 0 {
            term_by_ord.get(&(norm(dll), ord)).cloned()
        } else {
            term_by_key.get(&(norm(dll), key.to_string())).cloned()
        }
    };
    let mut selected: Vec<String> = Vec::new();
    let mut slots = 0i64;
    for d in decls {
        let module = norm(d.get("module").and_then(|x| x.as_str()).unwrap_or(""));
        let ordinal = d.get("ordinal").and_then(|x| x.as_i64()).unwrap_or(-1);
        let name = d.get("def_name").and_then(|x| x.as_str()).unwrap_or("");
        let param_types = strs(d.get("param_types"));
        slots += param_types.len() as i64;
        let evidence = evidence_by_decl
            .get(&(module.clone(), name.to_string()))
            .cloned()
            .unwrap_or_default();
        let facts = facts_by_decl
            .get(&(module.clone(), ordinal))
            .cloned()
            .unwrap_or_default();
        for pos in indirect_transfer_gate_positions(
            &param_types,
            &evidence,
            &facts,
            &terminal,
        ) {
            selected.push(format!("[{},{},{}]", esc(&module), ordinal, pos));
        }
    }
    println!(
        "{{\"selected\":[{}],\"stats\":{{\"decls\":{},\"slots\":{},\
         \"facts\":{},\"ord_from_iat\":{},\"ord_name_import\":{},\
         \"ord_resolved_via_export_table\":{},\
         \"terminal_unresolved\":{}}}}}",
        selected.join(","),
        decls.len(),
        slots,
        facts,
        ord_iat,
        ord_name,
        ord_resolved,
        unresolved
    );
}

/// Body pair-production census harness (cycle 115, P77): every
/// export in the production module set (ROM + shipped extras,
/// as transfer_census) with its record-only pair-production
/// facts (cfg_width::ret_pair_production_facts) and direct CFG
/// width facts computed for every declaration (no width_shape
/// gate, so the gate's blind spot is part of the denominator).
/// Body bounds follow analyze_module (pdata exact end, else
/// next function start).  Record only; no type decision reads
/// this.
fn pair_prod_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let strs = |v: &[String]| -> String {
        v.iter().map(|s| esc(s)).collect::<Vec<_>>().join(",")
    };
    let mut rows: Vec<String> = Vec::new();
    let mut n_modules = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let pd = parse_pdata(&pe, data);
        let mut starts: Vec<u32> = pd.starts();
        for e in &pe.exports {
            if e.forwarder.is_none() {
                starts.push(e.rva & !1);
            }
        }
        if pe.entry_rva != 0 {
            starts.push(pe.entry_rva & !1);
        }
        starts.sort_unstable();
        starts.dedup();
        let mlow = name.to_lowercase();
        for e in &pe.exports {
            let start = e.rva & !1;
            let next = starts
                .iter()
                .copied()
                .find(|s| *s > start)
                .unwrap_or(start + 4096);
            let (end, pdata_thumb) = pd.scan_bounds(start, next);
            let is_thumb = e.rva & 1 == 1 || pdata_thumb;
            let key = match &e.name {
                Some(nm) if !nm.is_empty() => nm.clone(),
                _ => format!("Ordinal_{}", e.ordinal),
            };
            let mut abstain = "";
            let mut n_insns = 0usize;
            let mut prod: Vec<String> = Vec::new();
            let mut cfg: Vec<String> = Vec::new();
            if e.forwarder.is_some() {
                abstain = "forwarder";
            } else if is_thumb {
                abstain = "thumb";
            } else {
                let size = (end as i64 - start as i64).min(8192);
                if size <= 0 {
                    abstain = "no-body";
                } else if let Some(off) = pe.rva_to_offset(start) {
                    if off >= data.len() {
                        abstain = "no-body";
                    } else {
                        let code =
                            &data[off..(off + size as usize).min(data.len())];
                        let decoded = disasm_arm(
                            code,
                            pe.image_base.wrapping_add(start),
                        );
                        n_insns = decoded.len();
                        if decoded.len() > 2048 {
                            abstain = "too-large";
                        }
                        prod = wince_core::cfg_width::ret_pair_production_facts(
                            &decoded, false,
                        );
                        cfg = wince_core::cfg_width::cfg_width_facts(
                            &decoded, false,
                        );
                    }
                } else {
                    abstain = "no-body";
                }
            }
            rows.push(format!(
                "{{\"module\":{},\"key\":{},\"ordinal\":{},\"rva\":{},\
                 \"forwarder\":{},\"thumb\":{},\"n_insns\":{},\
                 \"abstain\":{},\"prod_facts\":[{}],\"cfg_width\":[{}]}}",
                esc(&mlow),
                esc(&key),
                e.ordinal,
                e.rva,
                opt_str(&e.forwarder),
                is_thumb,
                n_insns,
                esc(abstain),
                strs(&prod),
                strs(&cfg),
            ));
        }
    }
    eprintln!(
        "pair-prod-census {} modules {} rows {:.1}ms",
        n_modules,
        rows.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "{{\"modules\":{},\"rows\":[{}]}}",
        n_modules,
        rows.join(",")
    );
}

/// Caller allocation size census harness (cycle 107, P66):
/// every call site in the production module set (ROM + shipped
/// extras, as format_census) with its per-position setup kinds
/// and, for stack-addr positions, the caller frame allocation
/// record (class / U_frame / U_nextaddr / S candidate, anchor
/// = caller module + call RVA + slot).  Record only; no rule
/// reads this yet.
fn alloc_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, _ce) =
        wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let mut by_dll_ord: BTreeMap<(String, i64), String> = BTreeMap::new();
    for (name, data) in &mods {
        if let Ok(pe) = parse_pe(data) {
            for e in &pe.exports {
                by_dll_ord.insert(
                    (name.to_lowercase(), e.ordinal as i64),
                    wince_core::callsites::export_key(e),
                );
            }
        }
    }
    let resolve = |dll: &str, key: &str| -> String {
        if let Some(n) = key
            .strip_prefix("Ordinal_")
            .and_then(|n| n.parse::<i64>().ok())
        {
            if let Some(k) = by_dll_ord.get(&(dll.to_string(), n)) {
                return k.clone();
            }
        }
        key.to_string()
    };
    let opt = |v: Option<i64>| match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let mut rows: Vec<String> = Vec::new();
    let mut n_modules = 0usize;
    let mut n_sites = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let mlow = name.to_lowercase();
        let (exports_by_rva, func_starts, iat) =
            wince_core::callsites::module_inputs(&pe, data);
        let sites = wince_core::callsites::scan_callsites(
            &pe, data, &mlow, &exports_by_rva, &iat, &func_starts, &gmap,
        );
        n_sites += sites.len();
        for cs in &sites {
            if cs.arg_setup.is_empty() && cs.arg_alloc.is_empty() {
                continue;
            }
            let setup: Vec<String> = cs
                .arg_setup
                .iter()
                .map(|(pos, kinds)| {
                    let inner: Vec<String> = kinds
                        .iter()
                        .map(|(k, n)| format!("{}:{}", esc(k), n))
                        .collect();
                    format!("{}:{{{}}}", esc(&pos.to_string()), inner.join(","))
                })
                .collect();
            let alloc: Vec<String> = cs
                .arg_alloc
                .iter()
                .map(|(pos, a)| {
                    format!(
                        "{}:{{\"class\":{},\"slot\":{},\"frame_total\":{},\"u_frame\":{},\"u_nextaddr\":{},\"s\":{}}}",
                        esc(&pos.to_string()),
                        esc(&a.class),
                        a.slot,
                        opt(a.frame_total),
                        opt(a.u_frame),
                        opt(a.u_nextaddr),
                        opt(a.s_candidate),
                    )
                })
                .collect();
            rows.push(format!(
                "{{\"caller\":{},\"caller_rva\":{},\"target_dll\":{},\"target_key\":{},\"argc\":{},\"setup\":{{{}}},\"alloc\":{{{}}}}}",
                esc(&mlow),
                opt(cs.caller_rva),
                esc(&cs.target_dll),
                esc(&resolve(&cs.target_dll, &cs.target_key)),
                opt(cs.argc),
                setup.join(","),
                alloc.join(","),
            ));
        }
    }
    eprintln!(
        "alloc-census {} modules {} sites {} rows {:.1}ms",
        n_modules,
        n_sites,
        rows.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "{{\"modules\":{},\"sites\":{},\"rows\":[{}]}}",
        n_modules,
        n_sites,
        rows.join(",")
    );
}

/// BOOL-return second-evidence census harness (cycle 109,
/// P24): every call site in the production module set with
/// the established retval consumption fields plus the
/// parallel-tracker shapes (flag-setting zero test, memory
/// round-trip zero test, cmp1/bit0 tests, store widths,
/// consumer normalization) and the containing caller export
/// when the caller function is itself an export.  Record
/// only; no inference rule reads this yet.
fn bool_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, _ce) =
        wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    let mut by_dll_ord: BTreeMap<(String, i64), String> = BTreeMap::new();
    for (name, data) in &mods {
        if let Ok(pe) = parse_pe(data) {
            for e in &pe.exports {
                by_dll_ord.insert(
                    (name.to_lowercase(), e.ordinal as i64),
                    wince_core::callsites::export_key(e),
                );
            }
        }
    }
    let resolve = |dll: &str, key: &str| -> String {
        if let Some(n) = key
            .strip_prefix("Ordinal_")
            .and_then(|n| n.parse::<i64>().ok())
        {
            if let Some(k) = by_dll_ord.get(&(dll.to_string(), n)) {
                return k.clone();
            }
        }
        key.to_string()
    };
    let opt = |v: Option<i64>| match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let mut rows: Vec<String> = Vec::new();
    let mut n_modules = 0usize;
    let mut n_sites = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let mlow = name.to_lowercase();
        let (exports_by_rva, func_starts, iat) =
            wince_core::callsites::module_inputs(&pe, data);
        let sites = wince_core::callsites::scan_callsites(
            &pe, data, &mlow, &exports_by_rva, &iat, &func_starts, &gmap,
        );
        n_sites += sites.len();
        let sorted_starts: Vec<i64> = func_starts.iter().copied().collect();
        for cs in &sites {
            let caller_export = cs.caller_rva.and_then(|rva| {
                let idx = sorted_starts.partition_point(|f| *f <= rva);
                if idx == 0 {
                    return None;
                }
                let start = sorted_starts[idx - 1];
                exports_by_rva
                    .get(&start)
                    .or_else(|| exports_by_rva.get(&(start & !1)))
                    .map(|e| wince_core::callsites::export_key(e))
            });
            let flow: Vec<String> = cs
                .retval_flow
                .iter()
                .map(|(d, k, pos)| {
                    format!("[{},{},{}]", esc(d), esc(&resolve(d, k)), pos)
                })
                .collect();
            let widths: Vec<String> =
                cs.retval_store_widths.iter().map(|w| w.to_string()).collect();
            let norms: Vec<String> =
                cs.retval_normalize.iter().map(|k| esc(k)).collect();
            let cmps: Vec<String> =
                cs.retval_cmp_consts.iter().map(|v| v.to_string()).collect();
            rows.push(format!(
                "{{\"caller\":{},\"caller_rva\":{},\"caller_export\":{},\"target_dll\":{},\"target_key\":{},\"argc\":{},\"zt\":{},\"ztf\":{},\"ztm\":{},\"cmp1\":{},\"bit0\":{},\"deref\":{},\"widths\":[{}],\"norm\":[{}],\"flow\":[{}],\"returned\":{},\"stored\":{},\"ignored\":{},\"checked_null\":{},\"cmp\":[{}]}}",
                esc(&mlow),
                opt(cs.caller_rva),
                caller_export.as_deref().map(esc).unwrap_or("null".into()),
                esc(&cs.target_dll),
                esc(&resolve(&cs.target_dll, &cs.target_key)),
                opt(cs.argc),
                cs.retval_zero_test,
                cs.retval_zero_test_flag,
                cs.retval_zero_test_mem,
                cs.retval_cmp1_flag,
                cs.retval_bit0_test,
                cs.retval_deref_alias,
                widths.join(","),
                norms.join(","),
                flow.join(","),
                cs.retval_returned,
                cs.retval_stored,
                cs.retval_ignored,
                cs.retval_checked_null,
                cmps.join(","),
            ));
        }
    }
    eprintln!(
        "bool-census {} modules {} sites {} rows {:.1}ms",
        n_modules,
        n_sites,
        rows.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "{{\"modules\":{},\"sites\":{},\"rows\":[{}]}}",
        n_modules,
        n_sites,
        rows.join(",")
    );
}

/// Format-string census harness (cycle 32, P09): every call
/// site in the production module set (ROM + shipped extras +
/// caller extras) with its setup argc and '%'-literals by
/// argument position, a per-export body census of cmp #'%'
/// (callee-side format parsing corroboration), and a raw
/// section scan for format-like string runs (the unlinked
/// denominator; approximate, boundary rules in the output).
fn format_census(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, _ce) =
        wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut mods: Vec<(String, Vec<u8>)> = Vec::new();
    for m in &rom.modules {
        mods.push((m.name.clone(), m.pe.clone()));
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        mods.push((e.name.clone(), e.pe.clone()));
    }
    // Ordinal import resolution through the export tables, in
    // production order (later modules overwrite), mirroring
    // infer::apply_width_types' by_dll_ord.
    let mut by_dll_ord: std::collections::BTreeMap<(String, i64), String> =
        std::collections::BTreeMap::new();
    for (name, data) in &mods {
        if let Ok(pe) = parse_pe(data) {
            for e in &pe.exports {
                by_dll_ord.insert(
                    (name.to_lowercase(), e.ordinal as i64),
                    wince_core::callsites::export_key(e),
                );
            }
        }
    }
    let resolve = |dll: &str, key: &str| -> String {
        if let Some(n) = key
            .strip_prefix("Ordinal_")
            .and_then(|n| n.parse::<i64>().ok())
        {
            if let Some(k) = by_dll_ord.get(&(dll.to_string(), n)) {
                return k.clone();
            }
        }
        key.to_string()
    };
    let mut site_rows: Vec<String> = Vec::new();
    let mut body_rows: Vec<String> = Vec::new();
    let (mut unl_ascii, mut unl_utf16) = (0usize, 0usize);
    let mut n_modules = 0usize;
    for (name, data) in &mods {
        let pe = match parse_pe(data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        n_modules += 1;
        let mlow = name.to_lowercase();
        let (exports_by_rva, func_starts, iat) =
            wince_core::callsites::module_inputs(&pe, data);
        let sites = wince_core::callsites::scan_callsites(
            &pe, data, &mlow, &exports_by_rva, &iat, &func_starts, &gmap,
        );
        for cs in &sites {
            let lits: Vec<String> = cs
                .arg_format_literals
                .iter()
                .map(|(pos, lit)| {
                    format!(
                        "{}:{{\"utf16\":{},\"text\":{},\"route\":{},\"truncated\":{},\"rva\":{}}}",
                        esc(&pos.to_string()),
                        lit.utf16,
                        esc(&lit.text),
                        esc(&lit.route),
                        lit.truncated,
                        lit.rva
                    )
                })
                .collect();
            site_rows.push(format!(
                "{{\"caller\":{},\"caller_rva\":{},\"target_dll\":{},\"target_key\":{},\"target_key_resolved\":{},\"argc\":{},\"format_literals\":{{{}}}}}",
                esc(&mlow),
                cs.caller_rva.map(|v| v.to_string()).unwrap_or("null".into()),
                esc(&cs.target_dll),
                esc(&cs.target_key),
                esc(&resolve(&cs.target_dll, &cs.target_key)),
                cs.argc.map(|v| v.to_string()).unwrap_or("null".into()),
                lits.join(",")
            ));
        }
        // Body census: cmp #'%' inside each export's span
        // (export RVA to next known function start, cap 16KiB).
        let sorted: Vec<i64> = func_starts.iter().copied().collect();
        for e in &pe.exports {
            if e.forwarder.is_some() {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let end = sorted
                .iter()
                .copied()
                .find(|f| *f > start)
                .unwrap_or(start + 4096)
                .min(start + 16384);
            if end <= start {
                continue;
            }
            let off = match pe.rva_to_offset(start as u32) {
                Some(o) => o,
                None => continue,
            };
            if off >= data.len() {
                continue;
            }
            let code = &data[off..(off + (end - start) as usize).min(data.len())];
            let base_va = pe.image_base.wrapping_add(start as u32);
            let decoded = if e.rva & 1 == 1 {
                wince_core::thumb::disasm_thumb(code, base_va)
            } else {
                disasm_arm(code, base_va)
            };
            let (mut pct, mut conv) = (0usize, 0usize);
            for ins in &decoded {
                let mne = wince_core::arm::base_mnemonic(&ins.mnemonic);
                if mne == "cmp" || mne == "teq" || mne == "sub" {
                    let op = wince_core::opstr::format_operands(ins);
                    if let Some(imm) = owncode::parse_imm(&op) {
                        if imm == 0x25 {
                            pct += 1;
                        } else if b"diouxXeEfFgGaAcspnS".contains(&(imm as u8))
                            && imm < 128
                        {
                            conv += 1;
                        }
                    }
                }
            }
            if pct > 0 {
                body_rows.push(format!(
                    "{{\"module\":{},\"key\":{},\"cmp_percent\":{},\"cmp_conv\":{},\"span\":{}}}",
                    esc(&mlow),
                    esc(&wince_core::callsites::export_key(e)),
                    pct,
                    conv,
                    end - start
                ));
            }
        }
        // Unlinked format-like runs: maximal printable ASCII
        // runs (>=4) and UTF-16 ASCII runs (>=4 units) that
        // contain '%' followed by a specifier-ish tail.  Raw
        // section bytes; code bytes can form false runs, so
        // this is an upper-bound denominator only.
        let spec_tail = |b: u8| {
            b"diouxXeEfFgGaAcspnSC%0123456789.*-+ #Ihl".contains(&b)
        };
        for s in &pe.sections {
            let lo = s.raw_offset as usize;
            let hi = (lo + s.raw_size as usize).min(data.len());
            if lo >= hi {
                continue;
            }
            let raw = &data[lo..hi];
            let mut i = 0usize;
            while i < raw.len() {
                if (0x20..0x7F).contains(&raw[i]) {
                    let st = i;
                    while i < raw.len() && (0x20..0x7F).contains(&raw[i]) {
                        i += 1;
                    }
                    let run = &raw[st..i];
                    if run.len() >= 4
                        && run.windows(2).any(|w| w[0] == b'%' && spec_tail(w[1]))
                    {
                        unl_ascii += 1;
                    }
                } else {
                    i += 1;
                }
            }
            let mut i = 0usize;
            while i + 1 < raw.len() {
                if (0x20..0x7F).contains(&raw[i]) && raw[i + 1] == 0 {
                    let st = i;
                    let mut units: Vec<u8> = Vec::new();
                    while i + 1 < raw.len()
                        && (0x20..0x7F).contains(&raw[i])
                        && raw[i + 1] == 0
                    {
                        units.push(raw[i]);
                        i += 2;
                    }
                    let _ = st;
                    if units.len() >= 4
                        && units
                            .windows(2)
                            .any(|w| w[0] == b'%' && spec_tail(w[1]))
                    {
                        unl_utf16 += 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
    eprintln!(
        "format-census modules={} sites={} body_pct_exports={} unlinked_ascii={} unlinked_utf16={} {:.1}s",
        n_modules,
        site_rows.len(),
        body_rows.len(),
        unl_ascii,
        unl_utf16,
        t0.elapsed().as_secs_f64()
    );
    println!(
        "{{\"modules\":{},\"sites\":[{}],\"body_percent\":[{}],\"unlinked\":{{\"ascii_runs\":{},\"utf16_runs\":{},\"method\":\"maximal printable runs >=4 containing % + specifier-ish tail, raw section bytes; upper bound, code-byte false runs possible\"}}}}",
        n_modules,
        site_rows.join(","),
        body_rows.join(","),
        unl_ascii,
        unl_utf16
    );
}

fn modscan(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let pair = |p: &Option<(i64, i64)>| match p {
        Some((a, b)) => format!("[{a},{b}]"),
        None => "null".into(),
    };
    let mut out: Vec<String> = Vec::new();
    let (mut n_cf, mut n_alias, mut n_thunk) = (0usize, 0usize, 0usize);
    for m in rom.modules {
        let pe = match parse_pe(&m.pe) { Ok(p) => p, Err(_) => continue };
        let (exports_by_rva, func_starts, iat) =
            wince_core::callsites::module_inputs(&pe, &m.pe);
        let sorted: Vec<i64> = func_starts.iter().copied().collect();
        let pdata = wince_core::pdata::parse_pdata(&pe, &m.pe);
        let cf = wince_core::module_scan::apply_count_field_rule(
            &pe, &m.pe, &pdata, &sorted, &pe.exports, &std::collections::HashSet::new());
        let cf_rows: Vec<String> = cf.iter().map(|(k, (rf, rcf))| {
            if rf.is_some() { n_cf += 1; }
            format!("{}:[{},{}]", esc(k), pair(rf), pair(rcf))
        }).collect();
        let mut alias_rows: Vec<String> = Vec::new();
        for e in &pe.exports {
            if e.forwarder.is_some() { continue; }
            let va = pe.image_base as i64 + (e.rva & !1) as i64;
            let r = wince_core::module_scan::resolve_alias_chain(
                &pe, &m.pe, va, &sorted, &exports_by_rva, e.rva & 1 == 1);
            if r.is_some() { n_alias += 1; }
            alias_rows.push(match r {
                Some((rva, key)) => format!("[{rva},{}]", opt_str(&key)),
                None => "null".into(),
            });
        }
        let mut thunk_rows: Vec<String> = Vec::new();
        for s in &sorted {
            let r = wince_core::module_scan::resolve_iat_thunk_target(&pe, &m.pe, *s, &iat);
            if r.is_some() { n_thunk += 1; }
            thunk_rows.push(match r {
                Some((d, k, _ord)) => format!("[{},{}]", esc(&d), esc(&k)),
                None => "null".into(),
            });
        }
        out.push(format!("{}:{{\"cf\":{{{}}},\"alias\":[{}],\"thunk\":[{}]}}",
            esc(&m.name.to_lowercase()), cf_rows.join(","), alias_rows.join(","), thunk_rows.join(",")));
    }
    eprintln!("modscan cf={} alias={} thunk={} {:.1}ms", n_cf, n_alias, n_thunk, t0.elapsed().as_secs_f64()*1000.0);
    println!("{{{}}}", out.join(","));
}


/// Differential harness: analyze_module over every ROM module
/// (global_va_map ROM-only, as in the stage-4a callsites golden).
fn analyze(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let mut mods: Vec<(String, Vec<u8>, wince_core::pe::PEFile)> = Vec::new();
    for m in rom.modules {
        if let Ok(pe) = parse_pe(&m.pe) {
            mods.push((m.name, m.pe, pe));
        }
    }
    let gmap = wince_core::callsites::global_va_map(
        &mods.iter().map(|(n, _, pe)| (n.clone(), pe.clone())).collect::<Vec<_>>(),
    );
    let counts = |m: &std::collections::BTreeMap<i64, std::collections::BTreeMap<String, i64>>| {
        let parts: Vec<String> = m.iter().map(|(k, v)| {
            let inner: Vec<String> = v.iter().map(|(h, n)| format!("{}:{}", esc(h), n)).collect();
            format!("{}:{{{}}}", esc(&k.to_string()), inner.join(","))
        }).collect();
        format!("{{{}}}", parts.join(","))
    };
    let (mut n_own, mut n_sites, mut n_thunk) = (0usize, 0usize, 0usize);
    let mut out: Vec<String> = Vec::new();
    for (name, data, pe) in &mods {
        let a = wince_core::analyze_module::analyze_module_pe(name, pe, data, &gmap);
        n_own += a.owncode.len();
        n_sites += a.callsites.len();
        n_thunk += a.thunk_map.len();
        let exports: Vec<String> = a.exports.iter().map(|e| format!(
            "{{\"key\":{},\"ordinal\":{},\"rva\":{},\"name\":{},\"forwarder\":{}}}",
            esc(&e.key), e.ordinal, e.rva, opt_str(&e.name), opt_str(&e.forwarder))).collect();
        let own: Vec<String> = a.owncode.iter().map(|(k, oc)| {
            format!("{}:{}", esc(k), owncode_json(oc))
        }).collect();
        let sites: Vec<String> = a.callsites.iter().map(|cs| {
            let strong: Vec<String> = cs.arg_strong.iter().map(|(k, v)| {
                let inner: Vec<String> = v.iter().map(|h| esc(h)).collect();
                format!("{}:[{}]", esc(&k.to_string()), inner.join(","))
            }).collect();
            format!(
                "{{\"target_dll\":{},\"target_key\":{},\"argc\":{},\"arg_types\":{},\"arg_strong\":{{{}}},\"arg_consts\":{},\"retval_checked_null\":{},\"retval_used_ptr\":{},\"retval_stored\":{},\"retval_returned\":{},\"retval_ignored\":{},\"strings\":{}}}",
                esc(&cs.target_dll), esc(&cs.target_key),
                cs.argc.map(|x| x.to_string()).unwrap_or("null".into()),
                counts(&cs.arg_types), strong.join(","), counts(&cs.arg_consts),
                cs.retval_checked_null, cs.retval_used_ptr, cs.retval_stored,
                cs.retval_returned, cs.retval_ignored, cs.strings,
            )
        }).collect();
        let thunk: Vec<String> = a.thunk_map.iter().map(|(k, (d, key))| {
            format!("{}:[{},{}]", esc(&k.to_string()), esc(d), esc(key))
        }).collect();
        out.push(format!(
            "{}:{{\"module\":{},\"exports\":[{}],\"owncode\":{{{}}},\"callsites\":[{}],\"thunk_map\":{{{}}},\"pdb\":{},\"n_funcs\":{}}}",
            esc(&a.module), esc(&a.module), exports.join(","), own.join(","),
            sites.join(","), thunk.join(","), opt_str(&a.pdb), a.n_funcs,
        ));
    }
    eprintln!("analyze {} modules owncode={} sites={} thunk={} {:.1}ms",
        mods.len(), n_own, n_sites, n_thunk, t0.elapsed().as_secs_f64() * 1000.0);
    println!("{{{}}}", out.join(","));
}


/// Differential harness: extras collection + analyze_module over
/// ROM + shipped record extras + shipped caller extras with the
/// production global VA map (extras setdefault).
fn analyze_all(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let extras: Vec<_> = all_extras.iter().filter(|e| e.exports > 0 && e.shipped).collect();
    let caller: Vec<_> = all_extras.iter().filter(|e| e.exports == 0 && e.shipped).collect();
    eprintln!("extras total={} record={} caller={} unshipped={} {:.1}ms",
        all_extras.len(), extras.len(), caller.len(),
        all_extras.iter().filter(|e| !e.shipped).count(),
        t0.elapsed().as_secs_f64() * 1000.0);
    for e in &all_extras {
        eprintln!("extra {} origin={} shipped={} exports={} bytes={}",
            e.name, e.origin, e.shipped, e.exports, e.pe.len());
    }
    let (gmap, ce) = wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    eprintln!("gmap={} ce={:?}", gmap.len(), ce);
    let counts = |m: &std::collections::BTreeMap<i64, std::collections::BTreeMap<String, i64>>| {
        let parts: Vec<String> = m.iter().map(|(k, v)| {
            let inner: Vec<String> = v.iter().map(|(h, n)| format!("{}:{}", esc(h), n)).collect();
            format!("{}:{{{}}}", esc(&k.to_string()), inner.join(","))
        }).collect();
        format!("{{{}}}", parts.join(","))
    };
    let dump = |a: &wince_core::analyze_module::ModuleAnalysis| -> String {
        let exports: Vec<String> = a.exports.iter().map(|e| format!(
            "{{\"key\":{},\"ordinal\":{},\"rva\":{},\"name\":{},\"forwarder\":{}}}",
            esc(&e.key), e.ordinal, e.rva, opt_str(&e.name), opt_str(&e.forwarder))).collect();
        let own: Vec<String> = a.owncode.iter().map(|(k, oc)| {
            format!("{}:{}", esc(k), owncode_json(oc))
        }).collect();
        let sites: Vec<String> = a.callsites.iter().map(|cs| {
            let strong: Vec<String> = cs.arg_strong.iter().map(|(k, v)| {
                let inner: Vec<String> = v.iter().map(|h| esc(h)).collect();
                format!("{}:[{}]", esc(&k.to_string()), inner.join(","))
            }).collect();
            format!(
                "{{\"target_dll\":{},\"target_key\":{},\"argc\":{},\"arg_types\":{},\"arg_strong\":{{{}}},\"arg_consts\":{},\"retval_checked_null\":{},\"retval_used_ptr\":{},\"retval_stored\":{},\"retval_returned\":{},\"retval_ignored\":{},\"strings\":{}}}",
                esc(&cs.target_dll), esc(&cs.target_key),
                cs.argc.map(|x| x.to_string()).unwrap_or("null".into()),
                counts(&cs.arg_types), strong.join(","), counts(&cs.arg_consts),
                cs.retval_checked_null, cs.retval_used_ptr, cs.retval_stored,
                cs.retval_returned, cs.retval_ignored, cs.strings,
            )
        }).collect();
        let thunk: Vec<String> = a.thunk_map.iter().map(|(k, (d, key))| {
            format!("{}:[{},{}]", esc(&k.to_string()), esc(d), esc(key))
        }).collect();
        format!(
            "{{\"module\":{},\"exports\":[{}],\"owncode\":{{{}}},\"callsites\":[{}],\"thunk_map\":{{{}}},\"pdb\":{},\"n_funcs\":{}}}",
            esc(&a.module), exports.join(","), own.join(","),
            sites.join(","), thunk.join(","), opt_str(&a.pdb), a.n_funcs,
        )
    };
    let mut out: Vec<String> = Vec::new();
    let (mut n_own, mut n_sites) = (0usize, 0usize);
    for m in &rom.modules {
        if let Ok(a) = wince_core::analyze_module::analyze_module(&m.name, &m.pe, &gmap) {
            n_own += a.owncode.len(); n_sites += a.callsites.len();
            out.push(format!("{}:{}", esc(&a.module), dump(&a)));
        }
    }
    for e in extras.iter().chain(caller.iter()) {
        if let Ok(a) = wince_core::analyze_module::analyze_module(&e.name, &e.pe, &gmap) {
            n_own += a.owncode.len(); n_sites += a.callsites.len();
            out.push(format!("{}:{}", esc(&a.module), dump(&a)));
        }
    }
    eprintln!("analyze-all {} analyses owncode={} sites={} {:.1}ms",
        out.len(), n_own, n_sites, t0.elapsed().as_secs_f64() * 1000.0);
    println!("{{{}}}", out.join(","));
}

/// Stage-5 harness: analyze ROM + shipped extras (185 analyses,
/// in production order), then infer_signatures with the image
/// CE version.
fn infer_sig(emmc: &str) {
    let t0 = std::time::Instant::now();
    let rom = wince_core::romimage::parse_emmc(emmc, None).expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let (gmap, ce) = wince_core::extras::global_va_map_and_ce_version(&rom, &all_extras);
    let mut analyses: Vec<wince_core::model::Json> = Vec::new();
    for m in &rom.modules {
        if let Ok(a) = wince_core::analyze_module::analyze_module(&m.name, &m.pe, &gmap) {
            analyses.push(wince_core::infer::analysis_json(&a));
        }
    }
    // Production order (infer_run): ROM TOC, record extras, caller extras.
    for e in all_extras.iter().filter(|e| e.shipped && e.exports > 0) {
        if let Ok(a) = wince_core::analyze_module::analyze_module(&e.name, &e.pe, &gmap) {
            analyses.push(wince_core::infer::analysis_json(&a));
        }
    }
    for e in all_extras.iter().filter(|e| e.shipped && e.exports == 0) {
        if let Ok(a) = wince_core::analyze_module::analyze_module(&e.name, &e.pe, &gmap) {
            analyses.push(wince_core::infer::analysis_json(&a));
        }
    }
    let t_analyze = t0.elapsed().as_secs_f64();
    let ce_version = ce.map(|(maj, min)| (maj as i64, min as i64));
    let results = wince_core::infer::infer_signatures(
        &analyses,
        &std::collections::BTreeMap::new(),
        ce_version,
    );
    let (mut total, mut usable) = (0usize, 0usize);
    for (_, entries) in results.fields() {
        for (_, e) in entries.fields() {
            total += 1;
            if matches!(e.get("sig_confidence").and_then(|v| v.as_str()), Some("medium") | Some("high")) {
                usable += 1;
            }
        }
    }
    eprintln!("infer-sig analyses={} total={} usable={} ce={:?} analyze={:.2}s infer={:.2}s",
        analyses.len(), total, usable, ce_version, t_analyze,
        t0.elapsed().as_secs_f64() - t_analyze);
    println!("{}", results.to_compact());
}

/// `infer` subcommand: run_inference CLI (mirrors
/// `extract/infer_run.py` flags; evidence files are explicit
/// paths only, never bundled).
fn pseudo_one(args: &[String]) {
    let emmc = args.get(2).expect("emmc");
    let mlow = args.get(3).expect("module");
    let key = args.get(4).expect("export");
    let filed: Option<i64> = args.get(5).and_then(|s| s.parse().ok());
    let rom = wince_core::romimage::parse_emmc(emmc, None)
        .expect("parse_emmc");
    let all_extras = wince_core::extras::collect_extra_modules(emmc, &rom);
    let mut module_pe: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for m in &rom.modules {
        if seen.insert(m.name.to_lowercase()) {
            module_pe.push((m.name.to_lowercase(), m.pe.clone()));
        }
    }
    for e in all_extras
        .iter()
        .filter(|e| e.shipped && e.exports > 0)
        .chain(all_extras.iter().filter(|e| e.shipped && e.exports == 0))
    {
        if seen.insert(e.name.to_lowercase()) {
            module_pe.push((e.name.to_lowercase(), e.pe.clone()));
        }
    }
    let obs = wince_core::pseudo::debug_observe(&module_pe, mlow, key, filed);
    println!("{}", obs.to_pretty(true, false));
}

/// Parse `--flag value` / `--flag=value` / boolean flags after the
/// subcommand; returns (positionals, [(name, Option<value>)]).
fn parse_flags(
    args: &[String],
    bool_flags: &[&str],
) -> (Vec<String>, Vec<(String, Option<String>)>) {
    let mut positionals = Vec::new();
    let mut flags: Vec<(String, Option<String>)> = Vec::new();
    let mut i = 2usize;
    while i < args.len() {
        let arg = &args[i];
        if let Some(flag) = arg.strip_prefix("--") {
            let (name, inline_val) = match flag.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (flag.to_string(), None),
            };
            if bool_flags.contains(&name.as_str()) {
                flags.push((name, None));
            } else {
                let value = match inline_val {
                    Some(v) => Some(v),
                    None => {
                        i += 1;
                        args.get(i).cloned()
                    }
                };
                flags.push((name, value));
            }
        } else {
            positionals.push(arg.clone());
        }
        i += 1;
    }
    (positionals, flags)
}

fn flag_value<'a>(
    flags: &'a [(String, Option<String>)],
    name: &str,
) -> Option<&'a str> {
    flags
        .iter()
        .rev()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| v.as_deref())
}

/// `link` subcommand: mirrors `sdk/pelink.py` main.
fn link_cli(args: &[String]) {
    let (positionals, flags) = parse_flags(args, &["dll"]);
    if positionals.len() < 2 {
        eprintln!(
            "usage: wince-core link <obj> <out> --def-dir DIR [--dll] [--entry SYM] [--exports a,b] [--base 0x10000] [--dll-override NAME=DLL.dll]... [--preferred-dll DLL.dll]"
        );
        std::process::exit(2);
    }
    let mut opts = wince_core::pelink::LinkOptions::default();
    for (name, value) in &flags {
        match name.as_str() {
            "dll" => opts.dll = true,
            "entry" => {
                opts.entry_sym =
                    value.clone().unwrap_or_else(|| "WinMain".into())
            }
            "exports" => {
                opts.export_names = value
                    .as_deref()
                    .unwrap_or("")
                    .split(',')
                    .filter(|e| !e.is_empty())
                    .map(|e| e.to_string())
                    .collect()
            }
            "base" => {
                let text = value.as_deref().unwrap_or("0x10000");
                opts.base = parse_int_auto(text).unwrap_or(0x10000) as u32;
            }
            "def-dir" => opts.def_dir = value.clone(),
            "dll-override" => {
                let item = value.as_deref().unwrap_or("");
                match item.split_once('=') {
                    Some((name, dllname)) => {
                        opts.dll_overrides
                            .insert(name.to_string(), dllname.to_string());
                    }
                    None => {
                        eprintln!(
                            "--dll-override expects NAME=DLL.dll, got {item:?}"
                        );
                        std::process::exit(2);
                    }
                }
            }
            "preferred-dll" => opts.preferred_dll = value.clone(),
            other => {
                eprintln!("unknown flag: --{other}");
                std::process::exit(2);
            }
        }
    }
    if opts.def_dir.is_none() {
        eprintln!("link: --def-dir is required");
        std::process::exit(2);
    }
    if let Err(e) =
        wince_core::pelink::link(&positionals[0], &positionals[1], &opts)
    {
        eprintln!("link failed: {e}");
        std::process::exit(1);
    }
}

fn parse_int_auto(text: &str) -> Option<i64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse().ok()
    }
}

/// `naming` subcommand: mirrors `naming/engine.py` main.
fn naming_cli(args: &[String]) {
    let (_positionals, flags) = parse_flags(args, &[]);
    let convention = flag_value(&flags, "convention")
        .unwrap_or(wince_core::naming::DEFAULT_CONVENTION)
        .to_string();
    let inference_path = match flag_value(&flags, "inference") {
        Some(p) => p.to_string(),
        None => {
            eprintln!(
                "usage: wince-core naming --inference PATH [--convention hungarian|own-dialect] [--exports module:export,...] [--out PATH]"
            );
            std::process::exit(2);
        }
    };
    let exports_arg = flag_value(&flags, "exports").unwrap_or("");
    let out_path = flag_value(&flags, "out").unwrap_or("");
    let text = match std::fs::read_to_string(&inference_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("naming failed: {e}");
            std::process::exit(1);
        }
    };
    let inference = match wince_core::model::Json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("naming failed: {e}");
            std::process::exit(1);
        }
    };
    let wanted: Option<std::collections::HashSet<(String, String)>> =
        if exports_arg.is_empty() {
            None
        } else {
            Some(
                exports_arg
                    .split(',')
                    .map(|item| item.trim())
                    .filter(|item| !item.is_empty())
                    .filter_map(|item| {
                        item.split_once(':')
                            .map(|(m, e)| (m.to_string(), e.to_string()))
                    })
                    .collect(),
            )
        };
    let mut lines: Vec<String> = Vec::new();
    for (module, exports) in inference.fields() {
        for (export_name, record) in exports.fields() {
            if let Some(wanted) = &wanted {
                if !wanted.contains(&(module.clone(), export_name.clone())) {
                    continue;
                }
            }
            let evidence: Vec<String> = record
                .get("sig_evidence")
                .and_then(|v| v.as_arr())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let rec = wince_core::naming::NamingRecord {
                prototype: record
                    .get("prototype")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                sig_confidence: record
                    .get("sig_confidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("none")
                    .to_string(),
                sig_evidence: evidence,
                sig_source: record
                    .get("sig_source")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ghidra_prototype: record
                    .get("ghidra_prototype")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                name: String::new(),
            };
            match wince_core::naming::name_prototype(
                &rec,
                &convention,
                module,
                export_name,
            ) {
                Ok(named) => {
                    lines.push(named.format_comment());
                    lines.push(named.declaration());
                    lines.push(String::new());
                }
                Err(e) => {
                    eprintln!("naming failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
    let text = lines.join("\n");
    if out_path.is_empty() {
        print!("{text}");
    } else if let Err(e) = std::fs::write(out_path, text) {
        eprintln!("naming failed: {e}");
        std::process::exit(1);
    }
}
