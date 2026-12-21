//! Registration-table / dispatch label extraction (cycle 22, R1 /
//! P08+P19+P28).
//!
//! Measurement harness only: reads, from the device image alone,
//! (1) every CreateAPISet-shaped registration site the dynreg
//! scanner finds, including the bit-31 ("null-copy") handle
//! registrations cycle 13 discarded, with their table/info array
//! contents reconstructed the same way dynreg reconstructs adopted
//! buckets (raw image dwords + proven stores/copies);
//! (2) static function-pointer tables (runs of dwords resolving to
//! function starts, named when the target is an export);
//! (3) indirect-call dispatch sites with their load offset and the
//! caller-side argument-setup census in the preceding window;
//! (4) export-name strings and pc-literal xrefs to them / to tables.
//!
//! No contract value, module name, or verb argc is consulted here:
//! verb morphology only selects string candidates, exactly as it
//! selects the stream-family denominator elsewhere. Label grading
//! (exact / refutation / observation / lower-bound) happens in the
//! cycle analysis, not here. Reproducible from emmc.img only via
//! `wince-analyzer reg-labels <emmc.img>` (development subcommand).

use crate::dynreg::{info_entries, table_entries, Scanner};
use crate::infer::obj;
use crate::model::Json;
use crate::trap::{
    derive_from_mods, disasm, is_code, owner_mod, pc_literal, stub_purity,
    stub_stack_slots, Mod,
};
use std::collections::{HashMap, HashSet};

fn hex(v: u32) -> Json {
    Json::str(&format!("0x{v:x}"))
}
fn opt_hex(v: Option<u32>) -> Json {
    v.map(hex).unwrap_or(Json::Null)
}

const VERBS: [&str; 12] = [
    "Init", "Deinit", "Open", "Close", "Read", "Write", "Seek",
    "IOControl", "PowerUp", "PowerDown", "PreDeinit", "PreClose",
];

pub fn reg_labels_json(modules: &[(String, Vec<u8>)]) -> Json {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    let drv = derive_from_mods(&mods);
    let loader = drv.loader.clone();
    let argc_mask: i64 = loader.as_ref().map(|l| l.argc_mask).unwrap_or(0xf);
    let esz: u32 = loader
        .as_ref()
        .map(|l| 1u32 << l.entry_shift)
        .unwrap_or(8);
    let mod_by_name: HashMap<&str, &Mod> =
        mods.iter().map(|m| (m.name.as_str(), m)).collect();

    // ---- (1) registration sites (all creates, bit31 included) ----
    let mut scanner = Scanner::new(&mods);
    for (mi, mod_) in mods.iter().enumerate() {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let end = mod_.base.wrapping_add(mod_.func_end(s));
            if end.wrapping_sub(va) <= 0x4000 {
                scanner.scan(mi, va, end);
            }
        }
    }
    let mut creates: Vec<Json> = Vec::new();
    for c in &scanner.creates {
        let user = table_entries(&scanner, c, c.table, c.table);
        let kern = match c.kernel_table {
            Some(kt) => table_entries(&scanner, c, kt, c.table),
            None => user.clone(),
        };
        let info = info_entries(&scanner, c);
        let entries: Vec<Json> = (0..c.count as usize)
            .map(|i| {
                let (e0, e1) = info.get(i).copied().unwrap_or((0, 0));
                obj(vec![
                    ("u", Json::int(i as i64)),
                    ("impl_user_va", hex(user.get(i).copied().unwrap_or(0))),
                    ("impl_kernel_va", hex(kern.get(i).copied().unwrap_or(0))),
                    (
                        "impl_kernel_is_code",
                        Json::Bool(
                            kern.get(i).copied().unwrap_or(0) != 0
                                && is_code(&mods, kern[i]),
                        ),
                    ),
                    ("info_entry_va", hex(c.info.wrapping_add(i as u32 * esz))),
                    ("info_e0", hex(e0)),
                    ("info_e1", hex(e1)),
                    ("info_argc", Json::int((e0 as i64) & argc_mask)),
                ])
            })
            .collect();
        creates.push(obj(vec![
            ("module", Json::str(&c.module)),
            ("func_va", hex(c.site.1)),
            ("call_va", hex(c.site.2)),
            ("sig", Json::str(&c.sig)),
            ("count", Json::int(c.count as i64)),
            ("table_va", hex(c.table)),
            ("info_va", hex(c.info)),
            ("kernel_table_va", opt_hex(c.kernel_table)),
            (
                "bucket",
                c.bucket.map(|b| Json::int(b as i64)).unwrap_or(Json::Null),
            ),
            ("bit31", Json::Bool(c.bit31)),
            ("entries", Json::Arr(entries)),
        ]));
    }

    // Trap census rows for buckets that only bit31 sites register
    // (the rows cycle 13 could not join to an entry).
    let bit31_buckets: HashSet<i64> = scanner
        .creates
        .iter()
        .filter(|c| c.bit31)
        .filter_map(|c| c.bucket.map(|b| b as i64))
        .collect();
    let mut names_per_trap: HashMap<(i64, i64), HashSet<String>> =
        HashMap::new();
    for r in &drv.rows {
        if let Some(name) = &r.name {
            names_per_trap
                .entry((r.bucket, r.u))
                .or_default()
                .insert(name.clone());
        }
    }
    let mut trap_rows: Vec<Json> = Vec::new();
    for r in &drv.rows {
        if !bit31_buckets.contains(&r.bucket) {
            continue;
        }
        let (pure, why) = match (&r.name, mod_by_name.get(r.module.as_str()))
        {
            (Some(name), Some(m)) => stub_purity(m, name),
            _ => (false, "no-name-or-module".to_string()),
        };
        let export = r.name.as_ref().and_then(|name| {
            mod_by_name
                .get(r.module.as_str())
                .and_then(|m| m.exports.get(&Some(name.clone())))
        });
        trap_rows.push(obj(vec![
            ("module", Json::str(&r.module)),
            (
                "name",
                r.name.as_ref().map(|n| Json::str(n)).unwrap_or(Json::Null),
            ),
            (
                "ordinal",
                export
                    .map(|e| Json::int(e.ordinal as i64))
                    .unwrap_or(Json::Null),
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
                "names_per_trap",
                Json::int(
                    names_per_trap
                        .get(&(r.bucket, r.u))
                        .map(|s| s.len() as i64)
                        .unwrap_or(0),
                ),
            ),
            ("stub_pure", Json::Bool(pure)),
            ("stub_purity", Json::str(&why)),
            (
                "stub_stack_slots",
                Json::Arr(
                    match (&r.name, mod_by_name.get(r.module.as_str())) {
                        (Some(name), Some(m)) => stub_stack_slots(m, name)
                            .into_iter()
                            .map(|(pos, kind, origin)| {
                                obj(vec![
                                    ("pos", Json::int(pos)),
                                    ("kind", Json::str(kind)),
                                    ("origin", Json::str(&origin)),
                                ])
                            })
                            .collect(),
                        _ => Vec::new(),
                    },
                ),
            ),
        ]));
    }

    // ---- export VA map (for tables / strings) ----
    // VA (thumb bit cleared) -> [(module, name, ordinal)]
    let mut export_va: HashMap<u32, Vec<(String, String, u32)>> =
        HashMap::new();
    let mut export_names: HashSet<String> = HashSet::new();
    for m in &mods {
        for e in &m.pe.exports {
            if let Some(name) = &e.name {
                export_names.insert(name.clone());
                if e.forwarder.is_none() {
                    export_va
                        .entry(m.base.wrapping_add(e.rva & !1))
                        .or_default()
                        .push((m.name.clone(), name.clone(), e.ordinal));
                }
            }
        }
    }
    // Function-start VA -> module (internal vtable targets).
    let mut func_va: HashMap<u32, String> = HashMap::new();
    for m in &mods {
        for &s in &m.starts {
            func_va
                .entry(m.base.wrapping_add(s))
                .or_insert_with(|| m.name.clone());
        }
    }
    let resolve = |v: u32| -> Option<Json> {
        let va = v & !1;
        if let Some(hits) = export_va.get(&va) {
            let (m, n, o) = &hits[0];
            return Some(obj(vec![
                ("module", Json::str(m)),
                ("name", Json::str(n)),
                ("ordinal", Json::int(*o as i64)),
                ("thumb", Json::Bool(v & 1 != 0)),
                ("shared", Json::int(hits.len() as i64)),
            ]));
        }
        func_va.get(&va).map(|m| {
            obj(vec![
                ("module", Json::str(m)),
                ("name", Json::Null),
                ("ordinal", Json::Null),
                ("thumb", Json::Bool(v & 1 != 0)),
                ("shared", Json::int(1)),
            ])
        })
    };

    // ---- (2) static function-pointer tables ----
    // Runs of >=4 consecutive dwords in non-executable raw section
    // data, each 0 or resolving to a function start, >=4 resolved.
    let mut tables: Vec<Json> = Vec::new();
    let mut table_starts: HashSet<u32> = HashSet::new();
    for m in &mods {
        for s in &m.pe.sections {
            if s.characteristics & 0x2000_0000 != 0 || s.raw_size < 16 {
                continue;
            }
            let n = (s.raw_size / 4) as usize;
            let mut run: Vec<(u32, Option<Json>)> = Vec::new();
            let mut flush = |run: &mut Vec<(u32, Option<Json>)>,
                             tables: &mut Vec<Json>,
                             table_starts: &mut HashSet<u32>| {
                let resolved = run.iter().filter(|(_, r)| r.is_some()).count();
                if run.len() >= 4 && resolved >= 4 {
                    // Trim leading/trailing nulls.
                    let first = run.iter().position(|(_, r)| r.is_some()).unwrap();
                    let last = run.iter().rposition(|(_, r)| r.is_some()).unwrap();
                    let slice = &run[first..=last];
                    let va = m
                        .base
                        .wrapping_add(s.virtual_address)
                        .wrapping_add((first as u32) * 4);
                    table_starts.insert(va);
                    tables.push(obj(vec![
                        ("module", Json::str(&m.name)),
                        ("section", Json::str(&s.name)),
                        ("va", hex(va)),
                        ("slots", Json::int(slice.len() as i64)),
                        (
                            "entries",
                            Json::Arr(
                                slice
                                    .iter()
                                    .enumerate()
                                    .map(|(i, (v, r))| {
                                        obj(vec![
                                            ("slot", Json::int(i as i64)),
                                            ("value", hex(*v)),
                                            (
                                                "target",
                                                r.clone().unwrap_or(Json::Null),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]));
                }
                run.clear();
            };
            for i in 0..n {
                let off = s.raw_offset as usize + i * 4;
                let v = match m.data.get(off..off + 4) {
                    Some(b) => u32::from_le_bytes(b.try_into().unwrap()),
                    None => break,
                };
                if v == 0 {
                    run.push((v, None));
                } else if let Some(r) = resolve(v) {
                    run.push((v, Some(r)));
                } else {
                    flush(&mut run, &mut tables, &mut table_starts);
                }
            }
            flush(&mut run, &mut tables, &mut table_starts);
        }
    }

    // ---- (4a) export-name / verb strings ----
    // Wide and ASCII strings in raw section data whose text is an
    // export name somewhere in the image, or a stream verb / verb
    // suffix fragment. Recorded with VA for xref joining.
    let mut strings: Vec<Json> = Vec::new();
    let mut string_va: HashMap<(String, u32), String> = HashMap::new();
    let interesting = |text: &str| -> bool {
        export_names.contains(text)
            || VERBS.iter().any(|v| {
                text == *v
                    || text.ends_with(&format!("_{v}"))
                    || text == format!("_{v}")
            })
    };
    for m in &mods {
        for s in &m.pe.sections {
            if s.raw_size < 8 {
                continue;
            }
            let start = s.raw_offset as usize;
            let end = (start + s.raw_size as usize).min(m.data.len());
            let raw = &m.data[start..end];
            let base_va = m.base.wrapping_add(s.virtual_address);
            // Wide strings: printable ASCII as UTF-16LE, NUL ended.
            let mut i = 0usize;
            while i + 1 < raw.len() {
                if raw[i].is_ascii_graphic() && raw[i + 1] == 0 {
                    let st = i;
                    let mut text = String::new();
                    while i + 1 < raw.len()
                        && raw[i].is_ascii_graphic()
                        && raw[i + 1] == 0
                    {
                        text.push(raw[i] as char);
                        i += 2;
                    }
                    if text.len() >= 4
                        && i + 1 < raw.len()
                        && raw[i] == 0
                        && raw[i + 1] == 0
                        && interesting(&text)
                    {
                        let va = base_va.wrapping_add(st as u32);
                        string_va.insert((m.name.clone(), va), text.clone());
                        strings.push(obj(vec![
                            ("module", Json::str(&m.name)),
                            ("section", Json::str(&s.name)),
                            ("va", hex(va)),
                            ("wide", Json::Bool(true)),
                            ("text", Json::str(&text)),
                        ]));
                    }
                } else {
                    i += 1;
                }
            }
            // ASCII strings, NUL ended.
            let mut i = 0usize;
            while i < raw.len() {
                if raw[i].is_ascii_graphic() {
                    let st = i;
                    while i < raw.len() && raw[i].is_ascii_graphic() {
                        i += 1;
                    }
                    if i - st >= 4 && i < raw.len() && raw[i] == 0 {
                        let text =
                            String::from_utf8_lossy(&raw[st..i]).into_owned();
                        if interesting(&text) {
                            let va = base_va.wrapping_add(st as u32);
                            string_va.entry((m.name.clone(), va)).or_insert_with(|| text.clone());
                            strings.push(obj(vec![
                                ("module", Json::str(&m.name)),
                                ("section", Json::str(&s.name)),
                                ("va", hex(va)),
                                ("wide", Json::Bool(false)),
                                ("text", Json::str(&text)),
                            ]));
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    // ---- (3)+(4b) indirect dispatch sites and pc-literal xrefs ----
    // Linear scan per pdata function. For each indirect call
    // (blx reg / bx reg / ldr pc,[rn,#off]) record how the target
    // register was loaded (base reg + offset, if a simple load in
    // the preceding window) and the argument-setup census: last
    // write to each of r0-r3 and stack stores [sp,#k] within the
    // preceding 40 instructions, with intervening-call flag.
    let mut dispatch: Vec<Json> = Vec::new();
    let mut xrefs: Vec<Json> = Vec::new();
    for m in &mods {
        for &st in &m.starts {
            let va = m.base.wrapping_add(st);
            let end = m.base.wrapping_add(m.func_end(st));
            if end.wrapping_sub(va) > 0x4000 || end <= va {
                continue;
            }
            let insns = disasm(m, va, end);
            for (idx, ins) in insns.iter().enumerate() {
                // pc-literal xref to a recorded string/table.
                if ins.mnemonic.starts_with("ldr") && ins.rn == Some(15) {
                    if let Some(lit) = pc_literal(m, ins) {
                        if let Some(text) = string_va.get(&(m.name.clone(), lit)) {
                            xrefs.push(obj(vec![
                                ("module", Json::str(&m.name)),
                                ("func_va", hex(va)),
                                ("site_va", hex(ins.addr)),
                                ("kind", Json::str("string")),
                                ("target_va", hex(lit)),
                                ("text", Json::str(text)),
                                (
                                    "dst_reg",
                                    ins.rd
                                        .map(|r| Json::int(r as i64))
                                        .unwrap_or(Json::Null),
                                ),
                            ]));
                        } else if table_starts.contains(&lit) {
                            xrefs.push(obj(vec![
                                ("module", Json::str(&m.name)),
                                ("func_va", hex(va)),
                                ("site_va", hex(ins.addr)),
                                ("kind", Json::str("table")),
                                ("target_va", hex(lit)),
                                ("text", Json::Null),
                                (
                                    "dst_reg",
                                    ins.rd
                                        .map(|r| Json::int(r as i64))
                                        .unwrap_or(Json::Null),
                                ),
                            ]));
                        }
                    }
                }
                let mn = ins.mnemonic.as_str();
                let indirect = (mn == "blx" && ins.branch_target.is_none())
                    || mn == "bx"
                    || (mn.starts_with("ldr") && ins.rd == Some(15));
                if !indirect {
                    continue;
                }
                let target_reg = if mn.starts_with("ldr") {
                    None
                } else {
                    ins.rm
                };
                // Window census.
                let win_start = idx.saturating_sub(40);
                let mut last_write: [Option<u32>; 4] = [None; 4];
                let mut stack_stores: Vec<Json> = Vec::new();
                let mut load_src: Option<Json> = None;
                let mut intervening_call = false;
                let mut push_regs: Vec<i64> = Vec::new();
                for w in &insns[win_start..idx] {
                    let wmn = w.mnemonic.as_str();
                    if wmn == "bl" || wmn.starts_with("blx") {
                        intervening_call = true;
                        last_write = [None; 4];
                        stack_stores.clear();
                        continue;
                    }
                    if wmn.starts_with("push") || wmn.starts_with("stmdb") {
                        push_regs = (0..16)
                            .filter(|r| w.reglist & (1 << r) != 0)
                            .collect();
                    }
                    if let Some(rd) = w.rd {
                        if rd < 4
                            && !matches!(
                                wmn,
                                "cmp" | "cmn" | "tst" | "teq" | "str"
                                    | "strb" | "strh"
                            )
                            && !wmn.starts_with("str")
                        {
                            last_write[rd as usize] = Some(w.addr);
                        }
                        if Some(rd) == target_reg
                            && wmn.starts_with("ldr")
                            && w.pre_index
                            && !w.writeback
                        {
                            load_src = Some(obj(vec![
                                (
                                    "base_reg",
                                    w.rn.map(|r| Json::int(r as i64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "offset",
                                    w.imm.map(Json::int).unwrap_or(Json::Null),
                                ),
                                ("load_va", hex(w.addr)),
                            ]));
                        }
                    }
                    if wmn.starts_with("str")
                        && w.rn == Some(13)
                        && w.pre_index
                    {
                        stack_stores.push(obj(vec![
                            (
                                "offset",
                                w.imm.map(Json::int).unwrap_or(Json::Null),
                            ),
                            (
                                "src_reg",
                                w.rd.map(|r| Json::int(r as i64))
                                    .unwrap_or(Json::Null),
                            ),
                            ("site_va", hex(w.addr)),
                        ]));
                    }
                    if wmn.starts_with("pop") || wmn.starts_with("ldmia") {
                        for r in 0..4 {
                            if w.reglist & (1 << r) != 0 {
                                last_write[r] = Some(w.addr);
                            }
                        }
                    }
                }
                dispatch.push(obj(vec![
                    ("module", Json::str(&m.name)),
                    ("func_va", hex(va)),
                    ("call_va", hex(ins.addr)),
                    ("mnemonic", Json::str(mn)),
                    (
                        "target_reg",
                        target_reg
                            .map(|r| Json::int(r as i64))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "direct_load",
                        if mn.starts_with("ldr") {
                            obj(vec![
                                (
                                    "base_reg",
                                    ins.rn
                                        .map(|r| Json::int(r as i64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "offset",
                                    ins.imm.map(Json::int).unwrap_or(Json::Null),
                                ),
                            ])
                        } else {
                            Json::Null
                        },
                    ),
                    ("load_src", load_src.unwrap_or(Json::Null)),
                    (
                        "arg_writes",
                        Json::Arr(
                            last_write
                                .iter()
                                .map(|w| opt_hex(*w))
                                .collect(),
                        ),
                    ),
                    ("stack_stores", Json::Arr(stack_stores)),
                    (
                        "push_regs",
                        Json::Arr(
                            push_regs.iter().map(|r| Json::int(*r)).collect(),
                        ),
                    ),
                    ("intervening_call", Json::Bool(intervening_call)),
                ]));
            }
        }
    }

    let _ = owner_mod; // (kept for parity with psl_labels imports)
    obj(vec![
        ("format", Json::str("reg-labels/1")),
        (
            "derivation",
            obj(vec![
                ("applied", Json::Bool(drv.applied)),
                ("argc_mask", Json::int(argc_mask)),
                ("entry_size", Json::int(esz as i64)),
                (
                    "loader_va",
                    loader
                        .as_ref()
                        .map(|l| hex(l.va))
                        .unwrap_or(Json::Null),
                ),
                ("creates", Json::int(scanner.creates.len() as i64)),
                (
                    "bit31_creates",
                    Json::int(
                        scanner.creates.iter().filter(|c| c.bit31).count()
                            as i64,
                    ),
                ),
                ("tables", Json::int(tables.len() as i64)),
                ("strings", Json::int(strings.len() as i64)),
                ("dispatch_sites", Json::int(dispatch.len() as i64)),
                ("xrefs", Json::int(xrefs.len() as i64)),
            ]),
        ),
        ("creates", Json::Arr(creates)),
        ("trap_rows_bit31", Json::Arr(trap_rows)),
        ("tables", Json::Arr(tables)),
        ("strings", Json::Arr(strings)),
        ("dispatch", Json::Arr(dispatch)),
        ("xrefs", Json::Arr(xrefs)),
    ])
}

/// Disassemble a VA range in one module (development aid for
/// reading dispatch/loader functions identified by the census).
pub fn disasm_va(
    modules: &[(String, Vec<u8>)],
    module: &str,
    va: u32,
    len: u32,
) -> Option<String> {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(n, data)| Mod::new(n.clone(), data.clone()))
        .collect();
    let m = mods.iter().find(|m| m.name.eq_ignore_ascii_case(module))?;
    let insns = disasm(m, va, va.wrapping_add(len));
    let mut out = format!("{} base=0x{:x} va=0x{:x}\n", m.name, m.base, va);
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
