//! Golden-comparison / census driver for stage 1.
//!
//! Usage:
//!   wince-core dump <dir>    JSON per module file in <dir>
//!                            (PE fields, exports, imports, pdata)
//!   wince-core census <dir>  mnemonic counts over all .pdata
//!                            function bodies (ARM state)
//!
//! Output shape matches the Python golden dump used to verify the
//! port; this binary is a measurement harness, not the final CLI.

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
        Some("dump") => dump(args.get(2).expect("dir")),
        Some("census") => census(args.get(2).expect("dir")),
        Some("trap") => trap(args.get(2).expect("dir"), args.get(3).expect("names")),
        Some("dyn") => dynreg(args.get(2).expect("dir"), args.get(3).expect("names")),
        Some("fp") => fp(args.get(2).expect("dir")),
        Some("own") => own(args.get(2).expect("dir")),
        Some("tr") => tr(args.get(2).expect("dir"), args.get(3).expect("names")),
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
            eprintln!("usage: wince-core <dump|census> <module-dir>");
            std::process::exit(2);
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
    format!(
        concat!(
            "{{\"argc_reg\":{},\"argc_stack\":{},\"argc\":{},\"is_thunk\":{},",
            "\"thunk_kind\":{},\"returns_value\":{},\"returns_boolish\":{},",
            "\"returns_ptr\":{},\"saw_return\":{},\"frame_bytes\":{},",
            "\"n_insns\":{},\"body_hash\":{},\"body_n_insns\":{},",
            "\"body_hash2\":{},\"body_n_insns2\":{},\"dispatch_code\":{},",
            "\"arg_deref\":{},\"stack_ptr\":{},\"stack_sources\":{},",
            "\"rbw_regs\":{},\"is_tailcall_alias\":{},\"alias_target_va\":{},",
            "\"alias_target_rva\":null,\"alias_target_key\":null,",
            "\"alias_argc\":null,\"alias_argc_reg\":null,\"alias_argc_stack\":null,",
            "\"alias_target_rbw\":null,\"alias_returns_value\":null,",
            "\"alias_returns_boolish\":null,\"alias_returns_ptr\":null,",
            "\"alias_saw_return\":null,\"alias_arg_deref\":null,",
            "\"alias_stack_ptr\":null,\"is_stub\":{},\"wrapper_shape\":{},",
            "\"sealed_zero\":{},\"live_at_call\":{},\"indirect_call_live\":{},",
            "\"indirect_call_targets\":{},\"indirect_call_target_origins\":{},",
            "\"jumpthrough_call_live\":{},\"call_live\":{},",
            "\"call_const_regs\":{},\"call_synth_addr_regs\":{},",
            "\"call_arg_origin\":{},\"call_synth_addr_bases\":{},",
            "\"arg_deref_transfer\":[],\"arg_deref_subidx\":{},",
            "\"call_stack_stores\":{},\"tail_b_target_va\":{},",
            "\"tail_b_setup_const\":{},\"tail_b_setup_written\":{},",
            "\"call_targets\":{},\"unresolved_calls\":{},",
            "\"sealed_via_callee\":{},\"marshal_shape\":{},",
            "\"spill_addrtake_slots\":{},\"saw_tailcall\":{},",
            "\"passthrough_argc\":null,\"passthrough_target_rva\":null,",
            "\"passthrough_forwarded\":null,\"passthrough_consumed\":null,",
            "\"passthrough_calls\":null,\"internal_callee\":null,",
            "\"setup_tailcall\":null,\"returns_field\":null,",
            "\"returns_count_field\":null}}"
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
    )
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
