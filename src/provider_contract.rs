//! Provider registration-table contract derivation (cycle 57, V2).
//!
//! Mechanism (image bytes only; no hardcoded module names, export
//! names, addresses, or argc values): a registration loader in
//! the image resolves provider functions by name from a default
//! table of `{wide name, default handler}` entries and stores
//! the resolved pointers into a provider struct at consecutive
//! slots.  Dispatch wrappers then call through those slots.
//! This layer re-derives that contract from the image:
//!
//! 1. Find default tables: runs of >= 8 `{wide identifier
//!    string, same-module function start}` pairs with distinct
//!    names, confirmed by a loader function that references the
//!    table address as a pc literal and compares its loop
//!    counter against the entry count.  The slot base offset is
//!    read from the loader's destination add and its callers'
//!    struct-offset add; ambiguity abstains.
//! 2. Collect dispatch sites (s4 census indirect calls) in the
//!    table module whose base is the wrapper's arg0 and whose
//!    offset is a slot offset.  A wrapper belongs to the
//!    provider family when its callers pass arg0 loaded from
//!    the modal struct-field offset across candidate wrappers
//!    (the handle/volume field holding the provider struct);
//!    other dispatch families sharing the offset range (e.g.
//!    partition-driver helpers) are separated by that field.
//!    A wrapper with no internal caller-field record (reached
//!    only from outside the module) is admitted when the
//!    site's first argument has the provider-struct shape:
//!    the wrapper's arg1 passed through as context, or a load
//!    of a context field flanking the slot range.  Wrappers
//!    whose callers
//!    pass a different struct field stay excluded, so a
//!    foreign family sharing the offset range cannot vote.
//!    Loader callers also resolve a few provider functions
//!    individually by wide name and store them at struct
//!    offsets outside the table range; those name/offset
//!    pairs are read from the resolution sequence (name
//!    literal into r1, resolver call, store of the result
//!    register to the struct) and join the slot set under
//!    their base name (uppercase prefix stripped).
//! 3. Per site, the setup argc is an interval: the upper bound
//!    counts set positions (r0-r2, r3 unless it holds the
//!    loaded target, forwarded stack positions); the lower
//!    bound is the last explicitly set position + 1, where a
//!    pass-through position (origin = incoming arg of the same
//!    index) may be residue.  A slot contract argc is derived
//!    only when the site intervals intersect in one point.
//! 4. Gate: a declaration in a module exporting at least four
//!    slot names (bare or `<PREFIX>_<slot>`) filed below the
//!    derived contract argc is raised to it, keeping filed
//!    parameter types and appending DWORD positions.  Strong
//!    counter-evidence (direct caller setup agreeing with the
//!    filed argc, mangled prototype, forwarder, dispute
//!    marker) holds the row; a filed argc above the contract
//!    is never truncated.  Body-side under-use is not
//!    counter-evidence: an unused trailing parameter is
//!    invisible in the callee body.

use crate::arm::base_mnemonic;
use crate::infer::{entry, entry_mut, evidence_of, fs, obj, opt_str, set_evidence};
use crate::model::{parse_prototype, Json};
use crate::trap::{disasm, pc_literal, Mod};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct ProviderContract {
    pub slot: String,
    pub argc: i64,
    pub table_module: String,
    /// Provenance sites (cycle 70, W5; record only):
    /// `(owner_module, rva, kind)` with kind 11 = the
    /// registration-table entry for this slot (absent for
    /// individually resolved special slots) and kind 12 =
    /// each in-family dispatch call site whose setup
    /// interval contributed to the contract argc.  The
    /// gate records these via `sig_contract_sites` so
    /// anchors::attach moves them into
    /// `sig_anchors.contract`.
    pub sites: Vec<(String, i64, i64)>,
}

fn wide_ident_at(m: &Mod, va: u32) -> Option<String> {
    let rva = va.wrapping_sub(m.base);
    let off = m.pe.rva_to_offset(rva)?;
    let mut s = String::new();
    let mut i = off;
    while i + 1 < m.data.len() && s.len() < 64 {
        let (b, z) = (m.data[i], m.data[i + 1]);
        if b == 0 && z == 0 {
            break;
        }
        if z != 0 || !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        s.push(b as char);
        i += 2;
    }
    if s.len() >= 3
        && s.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
    {
        Some(s)
    } else {
        None
    }
}

fn offset_to_va(m: &Mod, off: usize) -> Option<u32> {
    for s in &m.pe.sections {
        let start = s.raw_offset as usize;
        let end = start + s.raw_size as usize;
        if start <= off && off < end {
            return Some(m.base + s.virtual_address + (off - start) as u32);
        }
    }
    None
}

struct Table {
    module: String,
    va: u32,
    /// Image base of the owner module (for site RVAs).
    base: u32,
    names: Vec<String>,
    base_offset: i64,
    /// Individually resolved slots outside the table range:
    /// (base name, struct offset).
    special: Vec<(String, i64)>,
}

struct LoaderInfo {
    base_offset: i64,
    loader_va: u32,
    /// (caller function VA, struct base register).
    callers: Vec<(u32, u8)>,
}

/// Loader confirmation + slot base derivation for one candidate
/// table.  Returns the base offset (struct-relative slot 0),
/// the loader, and its callers with their struct registers.
fn loader_info(m: &Mod, table_va: u32, count: usize) -> Option<LoaderInfo> {
    // Find loader functions: pc literal == table VA, a cmp
    // against the entry count, and a destination register that
    // is both a store base ([reg], imm 0) and stride-added by 4;
    // that register's other add immediate is the destination
    // start offset relative to the loader's arg2.
    let mut loader: Option<(u32, i64)> = None;
    for &start_rva in &m.starts {
        let start = m.base.wrapping_add(start_rva);
        let end = m.base.wrapping_add(m.func_end(start_rva));
        let insns = disasm(m, start, end);
        if !insns.iter().any(|i| pc_literal(m, i) == Some(table_va)) {
            continue;
        }
        let has_cmp = insns.iter().any(|i| {
            base_mnemonic(&i.mnemonic) == "cmp" && i.imm == Some(count as i64)
        });
        if !has_cmp {
            continue;
        }
        // store-base registers with imm 0
        let mut store_bases: HashSet<u8> = HashSet::new();
        for i in &insns {
            if base_mnemonic(&i.mnemonic) == "str"
                && i.imm.unwrap_or(0) == 0
            {
                if let Some(rn) = i.rn {
                    if rn != 13 {
                        store_bases.insert(rn);
                    }
                }
            }
        }
        let mut dest_add: Option<i64> = None;
        for reg in store_bases {
            let adds: Vec<i64> = insns
                .iter()
                .filter(|i| {
                    base_mnemonic(&i.mnemonic) == "add"
                        && i.rd == Some(reg)
                        && i.rn == Some(reg)
                        && i.imm.map(|v| (0..=64).contains(&v)).unwrap_or(false)
                })
                .filter_map(|i| i.imm)
                .collect();
            if adds.contains(&4) {
                for a in adds {
                    if a != 4 {
                        if dest_add.is_some() && dest_add != Some(a) {
                            return None;
                        }
                        dest_add = Some(a);
                    }
                }
            }
        }
        if let Some(a) = dest_add {
            if loader.is_some() {
                return None; // ambiguous loader
            }
            loader = Some((start, a));
        }
    }
    let (loader_va, dest_add) = loader?;
    // Callers: direct branch to the loader; the last
    // `add r2, reg, #B` before the call gives the struct offset
    // passed as arg2 and the struct base register.  All
    // callers must agree on the offset.
    let mut caller_add: Option<i64> = None;
    let mut callers: Vec<(u32, u8)> = Vec::new();
    for &start_rva in &m.starts {
        let start = m.base.wrapping_add(start_rva);
        if start == loader_va {
            continue;
        }
        let end = m.base.wrapping_add(m.func_end(start_rva));
        let insns = disasm(m, start, end);
        for (idx, i) in insns.iter().enumerate() {
            if i.branch_target != Some(loader_va) {
                continue;
            }
            let (b, reg) = insns[..idx].iter().rev().find_map(|j| {
                if base_mnemonic(&j.mnemonic) == "add"
                    && j.rd == Some(2)
                    && j.imm.map(|v| (0..=64).contains(&v)).unwrap_or(false)
                {
                    Some((j.imm?, j.rn?))
                } else {
                    None
                }
            })?;
            if caller_add.is_some() && caller_add != Some(b) {
                return None;
            }
            caller_add = Some(b);
            if !callers.contains(&(start, reg)) {
                callers.push((start, reg));
            }
        }
    }
    Some(LoaderInfo {
        base_offset: dest_add + caller_add?,
        loader_va,
        callers,
    })
}

/// Base name of a resolved provider function: strip one
/// uppercase `<PREFIX>_` when present.
fn base_name(name: &str) -> String {
    if let Some((prefix, rest)) = name.split_once('_') {
        if prefix.len() > 1
            && !rest.is_empty()
            && prefix
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return rest.to_string();
        }
    }
    name.to_string()
}

/// Individually resolved slots in loader callers: a wide name
/// literal loaded into r1, a resolver call (not the loader),
/// then a store of the result register (tracked through `mov`
/// copies) to the struct at an offset outside the table slot
/// range.  A base name resolving to two offsets is ambiguous
/// and dropped.
fn extract_special(
    m: &Mod,
    info: &LoaderInfo,
    count: usize,
) -> Vec<(String, i64)> {
    let lo = info.base_offset;
    let hi = info.base_offset + 4 * count as i64;
    let mut found: Vec<(String, i64)> = Vec::new();
    for &(caller_va, struct_reg) in &info.callers {
        let start_rva = caller_va.wrapping_sub(m.base);
        let end = m.base.wrapping_add(m.func_end(start_rva));
        let insns = disasm(m, caller_va, end);
        let mut pending: HashMap<u8, String> = HashMap::new();
        let mut name_load: Option<(usize, String)> = None;
        for (idx, i) in insns.iter().enumerate() {
            let mn = base_mnemonic(&i.mnemonic);
            if mn == "ldr" && i.rd == Some(1) {
                if let Some(name) =
                    pc_literal(m, i).and_then(|va| wide_ident_at(m, va))
                {
                    name_load = Some((idx, name));
                    continue;
                }
            }
            match mn {
                "bl" => {
                    let mut resolved = false;
                    if let Some((li, name)) = name_load.take() {
                        if idx - li <= 4
                            && i.branch_target != Some(info.loader_va)
                        {
                            pending.insert(0, name);
                            resolved = true;
                        }
                    }
                    if !resolved {
                        pending.remove(&0);
                    }
                    for r in 1..=3 {
                        pending.remove(&r);
                    }
                }
                "mov" => {
                    if let (Some(rd), Some(rm)) = (i.rd, i.rm) {
                        match pending.get(&rm).cloned() {
                            Some(n) => {
                                pending.insert(rd, n);
                            }
                            None => {
                                pending.remove(&rd);
                            }
                        }
                    }
                }
                "str" => {
                    if i.rn == Some(struct_reg) {
                        if let (Some(rd), Some(off)) = (i.rd, i.imm) {
                            if let Some(name) = pending.remove(&rd) {
                                if off > 0
                                    && off % 4 == 0
                                    && !(lo <= off && off < hi)
                                {
                                    let rec = (base_name(&name), off);
                                    if !found.contains(&rec) {
                                        found.push(rec);
                                    }
                                }
                            }
                        }
                    }
                }
                "cmp" | "tst" | "b" => {}
                _ => {
                    if let Some(rd) = i.rd {
                        pending.remove(&rd);
                    }
                }
            }
        }
    }
    // Drop base names resolving to more than one offset.
    let mut offsets: HashMap<String, HashSet<i64>> = HashMap::new();
    for (name, off) in &found {
        offsets.entry(name.clone()).or_default().insert(*off);
    }
    found.retain(|(name, _)| offsets[name.as_str()].len() == 1);
    found.sort();
    found
}

fn find_tables(mods: &[Mod]) -> Vec<Table> {
    let mut out = Vec::new();
    for m in mods {
        let func_starts: HashSet<u32> =
            m.starts.iter().map(|r| m.base.wrapping_add(*r)).collect();
        // aligned dword value by VA
        let mut dwords: BTreeMap<u32, u32> = BTreeMap::new();
        let mut off = 0usize;
        while off + 4 <= m.data.len() {
            if let Some(va) = offset_to_va(m, off) {
                if va % 4 == 0 {
                    let v = u32::from_le_bytes(
                        m.data[off..off + 4].try_into().unwrap(),
                    );
                    dwords.insert(va, v);
                }
            }
            off += 4;
        }
        let vas: Vec<u32> = dwords.keys().copied().collect();
        let mut i = 0usize;
        while i < vas.len() {
            // maximal run of {name, handler} pairs at va, va+8, ...
            let start_va = vas[i];
            let mut names: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            let mut va = start_va;
            loop {
                let (Some(&name_ptr), Some(&handler)) =
                    (dwords.get(&va), dwords.get(&va.wrapping_add(4)))
                else {
                    break;
                };
                let Some(name) = wide_ident_at(m, name_ptr) else {
                    break;
                };
                if !func_starts.contains(&handler) || !seen.insert(name.clone())
                {
                    break;
                }
                names.push(name);
                va = va.wrapping_add(8);
            }
            if names.len() >= 8 {
                let run_end = va;
                if let Some(info) = loader_info(m, start_va, names.len()) {
                    let special = extract_special(m, &info, names.len());
                    out.push(Table {
                        module: m.name.clone(),
                        va: start_va,
                        base: m.base,
                        names,
                        base_offset: info.base_offset,
                        special,
                    });
                }
                while i < vas.len() && vas[i] < run_end {
                    i += 1;
                }
                continue;
            }
            i += 1;
        }
    }
    out
}

fn setup_interval(args: &[String], stack_args: usize, offset: i64) -> (i64, i64) {
    let mut upper: i64 = 3;
    if args.get(3).map(|s| s.as_str())
        != Some(&format!("load[arg0+{offset:#x}]"))
    {
        upper = 4;
    }
    upper += stack_args as i64;
    let mut lower: i64 = 0;
    for i in 0..upper.min(4) {
        if args.get(i as usize).map(|s| s.as_str())
            != Some(&format!("arg{i}"))
        {
            lower = i + 1;
        }
    }
    if stack_args > 0 {
        lower = upper;
    }
    (lower, upper)
}

/// Caller arg0 load-field offset, e.g. `load[arg0+0x8]` -> 8.
fn caller_field_offset(origin: &str) -> Option<i64> {
    if !origin.starts_with("load[") || !origin.ends_with(']') {
        return None;
    }
    let inner = &origin[5..origin.len() - 1];
    let (_, off) = inner.rsplit_once('+')?;
    i64::from_str_radix(off.trim_start_matches("0x"), 16).ok()
}

/// Provider-struct shape of a dispatch site's first argument:
/// the wrapper's arg1 passed through as context, or a load of
/// one of the two context fields flanking the slot range
/// (immediately before it or immediately after it).  A load
/// from any other field is a different struct layout and
/// does not attribute the site.
fn provider_shape(args0: &str, base_offset: i64, count: usize) -> bool {
    if args0 == "arg1" {
        return true;
    }
    let Some(inner) = args0
        .strip_prefix("load[arg0+")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let Ok(k) = i64::from_str_radix(inner.trim_start_matches("0x"), 16)
    else {
        return false;
    };
    k == base_offset - 4 || k == base_offset + 4 * count as i64
}

pub struct ProviderDerivation {
    pub contracts: Vec<ProviderContract>,
    /// All slot names of confirmed tables (for family coverage).
    pub table_slots: Vec<String>,
    /// DLL names imported by at least one module (lowercase).
    /// Provider modules are loaded by name resolution, not
    /// imported; client API modules are imported widely.
    pub imported_dlls: HashSet<String>,
}

/// Derive provider contracts from the two constituent evidence
/// halves (cycle 69, W4): `use_table` is the registration-table
/// reading (slot identity, loader, special slots; contract
/// evidence) and `use_setup` is the dispatch-wrapper setup
/// reading (caller evidence read directly from module bytes).
/// A contract argc needs both: the table alone fixes no argc
/// and setup alone fixes no slot attribution, so masking
/// either half (LOSO sources `provider-table` /
/// `provider-setup`, implied by `contract` / `callsites`)
/// derives nothing rather than consuming a partial contract.
pub fn derive_provider_contracts(
    modules: &[(String, Vec<u8>)],
    use_table: bool,
    use_setup: bool,
) -> ProviderDerivation {
    if !use_table || !use_setup {
        return ProviderDerivation {
            contracts: Vec::new(),
            table_slots: Vec::new(),
            imported_dlls: HashSet::new(),
        };
    }
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(n, d)| Mod::new(n.clone(), d.clone()))
        .collect();
    let imported_dlls: HashSet<String> = mods
        .iter()
        .flat_map(|m| m.pe.imports.iter().map(|i| i.dll.to_lowercase()))
        .collect();
    let tables = find_tables(&mods);
    if tables.is_empty() {
        return ProviderDerivation {
            contracts: Vec::new(),
            table_slots: Vec::new(),
            imported_dlls,
        };
    }
    let mut table_slots: Vec<String> = Vec::new();
    for t in &tables {
        for n in t.names.iter().chain(t.special.iter().map(|(n, _)| n)) {
            if !table_slots.contains(n) {
                table_slots.push(n.clone());
            }
        }
    }
    let census = crate::s4_census::s4_census_json(modules);
    let indirect = census
        .get("indirect_calls")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let direct = census
        .get("direct_internal_calls")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    // wrapper func VA (sub_ form) -> caller arg0 field offsets
    let mut wrapper_fields: HashMap<String, Vec<i64>> = HashMap::new();
    for r in direct {
        let (Some(callee), Some(args)) = (
            r.get("callee_va").and_then(|v| v.as_str()),
            r.get("args").and_then(|v| v.as_arr()),
        ) else {
            continue;
        };
        if let Some(off) = args
            .first()
            .and_then(|v| v.as_str())
            .and_then(caller_field_offset)
        {
            wrapper_fields
                .entry(callee.to_string())
                .or_default()
                .push(off);
        }
    }

    let mut contracts = Vec::new();
    for table in &tables {
        // struct offset -> slot base names at that offset (an
        // individually resolved offset can carry several names,
        // one per loader caller family).
        let mut slot_offset: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for (i, n) in table.names.iter().enumerate() {
            slot_offset
                .entry(table.base_offset + 4 * i as i64)
                .or_default()
                .push(n.clone());
        }
        for (n, off) in &table.special {
            let names = slot_offset.entry(*off).or_default();
            if !names.contains(n) {
                names.push(n.clone());
            }
        }
        // candidate dispatch sites in the table module
        struct Site {
            offset: i64,
            wrapper: String,
            args0: String,
            interval: (i64, i64),
            /// Dispatch call RVA in the table module
            /// (provenance kind 12), if the census record
            /// carries a parseable call VA.
            call_rva: Option<i64>,
        }
        let mut sites: Vec<Site> = Vec::new();
        for r in indirect {
            if r.get("module").and_then(|v| v.as_str())
                != Some(table.module.as_str())
                || r.get("base_origin").and_then(|v| v.as_str()) != Some("arg0")
            {
                continue;
            }
            let Some(offset) = r.get("offset").and_then(|v| v.as_i64()) else {
                continue;
            };
            if !slot_offset.contains_key(&offset) {
                continue;
            }
            let args: Vec<String> = r
                .get("args")
                .and_then(|v| v.as_arr())
                .unwrap_or(&[])
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            let stack_args = r
                .get("stack_args")
                .and_then(|v| v.as_arr())
                .map(|a| a.len())
                .unwrap_or(0);
            let func_va = r
                .get("func_va")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let call_rva = r
                .get("call_va")
                .and_then(|v| v.as_str())
                .and_then(|s| {
                    u32::from_str_radix(
                        s.trim_start_matches("0x"),
                        16,
                    )
                    .ok()
                })
                .map(|va| va.wrapping_sub(table.base) as i64);
            sites.push(Site {
                offset,
                wrapper: format!("sub_{}", func_va.trim_start_matches("0x")),
                args0: args.first().cloned().unwrap_or_default(),
                interval: setup_interval(&args, stack_args, offset),
                call_rva,
            });
        }
        // modal caller field offset across candidate wrappers
        let mut field_wrappers: HashMap<i64, HashSet<String>> = HashMap::new();
        for s in &sites {
            if let Some(offs) = wrapper_fields.get(&s.wrapper) {
                for o in offs {
                    field_wrappers
                        .entry(*o)
                        .or_default()
                        .insert(s.wrapper.clone());
                }
            }
        }
        let modal = field_wrappers
            .iter()
            .max_by_key(|(_, ws)| ws.len())
            .map(|(o, _)| *o);
        let Some(modal) = modal else { continue };
        // Slot interval intersection over family sites.  A site
        // is in the family when its wrapper's callers pass the
        // modal struct field, or when the wrapper has no
        // internal caller-field record and the site's first
        // argument has the provider-struct shape.  Wrappers
        // whose callers pass a different field (a foreign
        // family sharing the offset range) never vote.
        let mut slot_interval: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
        let mut slot_dispatch: BTreeMap<i64, BTreeSet<i64>> =
            BTreeMap::new();
        for s in &sites {
            let fields = wrapper_fields.get(&s.wrapper);
            let in_family = match fields {
                Some(offs) => offs.contains(&modal),
                None => provider_shape(
                    &s.args0,
                    table.base_offset,
                    table.names.len(),
                ),
            };
            if !in_family {
                continue;
            }
            let e = slot_interval
                .entry(s.offset)
                .or_insert((i64::MIN, i64::MAX));
            e.0 = e.0.max(s.interval.0);
            e.1 = e.1.min(s.interval.1);
            if let Some(rva) = s.call_rva {
                slot_dispatch.entry(s.offset).or_default().insert(rva);
            }
        }
        for (offset, (lo, hi)) in slot_interval {
            if lo == hi && lo > 0 {
                for slot in &slot_offset[&offset] {
                    // Provenance sites (record only): the
                    // registration-table entry for in-table
                    // slots plus the contributing dispatch
                    // sites.  Special slots have no table
                    // entry and record dispatch sites only.
                    let mut sites: Vec<(String, i64, i64)> = Vec::new();
                    if let Some(i) =
                        table.names.iter().position(|n| n == slot)
                    {
                        let entry_rva = table
                            .va
                            .wrapping_sub(table.base)
                            as i64
                            + 8 * i as i64;
                        sites.push((
                            table.module.clone(),
                            entry_rva,
                            crate::anchors::SITE_PROVIDER_TABLE,
                        ));
                    }
                    if let Some(rvas) = slot_dispatch.get(&offset) {
                        for rva in rvas {
                            sites.push((
                                table.module.clone(),
                                *rva,
                                crate::anchors::SITE_PROVIDER_DISPATCH,
                            ));
                        }
                    }
                    contracts.push(ProviderContract {
                        slot: slot.clone(),
                        argc: lo,
                        table_module: table.module.clone(),
                        sites,
                    });
                }
            }
        }
    }
    ProviderDerivation {
        contracts,
        table_slots,
        imported_dlls,
    }
}

/// (slot, prefix) for an export named `<slot>` or
/// `<PREFIX>_<slot>` with an uppercase prefix.  The prefixed
/// form is tried first (longest slot wins) so a resolved name
/// carrying its own prefix still groups with its family.
fn slot_of_export<'a>(
    export: &str,
    slots: &HashSet<&'a str>,
) -> Option<(&'a str, String)> {
    let mut best: Option<(&str, String)> = None;
    for slot in slots {
        if let Some(prefix) = export.strip_suffix(slot) {
            if prefix.ends_with('_')
                && prefix
                    .trim_end_matches('_')
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && prefix.len() > 1
                && best.as_ref().map(|(b, _)| slot.len() > b.len()).unwrap_or(true)
            {
                best = Some((slot, prefix.trim_end_matches('_').to_string()));
            }
        }
    }
    if best.is_some() {
        return best;
    }
    slots.get(export).map(|slot| (*slot, String::new()))
}

fn provider_contract_veto(evidence: &[String]) -> Option<&'static str> {
    for t in evidence {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(n) = rest.strip_suffix("-agree") {
                if n.parse::<i64>().map(|v| v >= 1).unwrap_or(false) {
                    return Some("callsite-agree");
                }
            }
        }
        if t.contains("demangle") || t.contains("mangled") {
            return Some("mangled-prototype");
        }
        if t.starts_with("forwarder:") {
            return Some("forwarder");
        }
        for block in ["split", "dispute", "conflict", "withdrawn", "ghidra:disagree"] {
            if t.contains(block) {
                return Some("dispute-marker");
            }
        }
    }
    None
}

/// Provider-contract gate: raise family members filed below the
/// image-derived contract argc.  Returns (changes, held).
/// `use_table` / `use_setup` are the LOSO constituent switches
/// (see `derive_provider_contracts`); both true is the shipped
/// behavior.
pub fn apply_provider_contract_gate(
    results: &mut Json,
    modules: &[(String, Vec<u8>)],
    use_table: bool,
    use_setup: bool,
) -> (Vec<Json>, Vec<Json>) {
    let derivation = derive_provider_contracts(modules, use_table, use_setup);
    let contracts = &derivation.contracts;
    let mut changes = Vec::new();
    let mut held = Vec::new();
    if contracts.is_empty() {
        return (changes, held);
    }
    let contract_argc: HashMap<&str, i64> = contracts
        .iter()
        .map(|c| (c.slot.as_str(), c.argc))
        .collect();
    // Provenance sites per slot (record only, cycle 70).
    let mut contract_sites: HashMap<&str, Vec<(String, i64, i64)>> =
        HashMap::new();
    for c in contracts {
        let v = contract_sites.entry(c.slot.as_str()).or_default();
        for s in &c.sites {
            if !v.contains(s) {
                v.push(s.clone());
            }
        }
    }
    let all_slots: HashSet<&str> = derivation
        .table_slots
        .iter()
        .map(|s| s.as_str())
        .collect();
    // Family membership: a (module, prefix) pair covering at
    // least half of the table slots, in a module no other
    // module imports (providers are loaded by name resolution;
    // client API modules with slot-shaped names are imported).
    let mut family_slots: BTreeMap<(String, String), BTreeSet<&str>> =
        BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, _) in mod_out.fields() {
            if let Some((slot, prefix)) = slot_of_export(key, &all_slots) {
                family_slots
                    .entry((mod_name.clone(), prefix))
                    .or_default()
                    .insert(slot);
            }
        }
    }
    // A kernel twin (`k.<dll>`) of an imported client module
    // is the same client API surface, not a provider.
    let is_imported = |m: &str| {
        let lower = m.to_lowercase();
        derivation.imported_dlls.contains(&lower)
            || lower
                .strip_prefix("k.")
                .map(|base| derivation.imported_dlls.contains(base))
                .unwrap_or(false)
    };
    let families: HashSet<(String, String)> = family_slots
        .iter()
        .filter(|((m, _), s)| s.len() * 2 >= all_slots.len() && !is_imported(m))
        .map(|(k, _)| k.clone())
        .collect();

    let mut targets: Vec<(String, String, String, i64)> = Vec::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, _) in mod_out.fields() {
            if let Some((slot, prefix)) = slot_of_export(key, &all_slots) {
                if families.contains(&(mod_name.clone(), prefix)) {
                    if let Some(argc) = contract_argc.get(slot) {
                        targets.push((
                            mod_name.clone(),
                            key.clone(),
                            slot.to_string(),
                            *argc,
                        ));
                    }
                }
            }
        }
    }
    targets.sort();
    for (mod_name, key, slot, contract) in targets {
        let (proto, conf, kind, source, evidence) = {
            let e = entry(results, &mod_name, &key).unwrap();
            (
                fs(e, "prototype").map(|s| s.to_string()),
                fs(e, "sig_confidence").map(|s| s.to_string()),
                fs(e, "export_kind").map(|s| s.to_string()),
                fs(e, "sig_source").map(|s| s.to_string()),
                evidence_of(e),
            )
        };
        let Some(proto) = proto else { continue };
        if kind.as_deref() == Some("data") || proto.contains("...") {
            continue;
        }
        let (_, _, filed) = parse_prototype(proto.trim_end_matches(';'));
        let Some(filed) = filed.map(|v| v as i64) else {
            continue;
        };
        if filed == contract {
            continue;
        }
        let mut hold = |held: &mut Vec<Json>, reason: &str| {
            held.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("slot", Json::str(&slot)),
                ("filed_argc", Json::int(filed)),
                ("contract_argc", Json::int(contract)),
                ("reason", Json::str(reason)),
            ]));
        };
        if filed > contract {
            hold(&mut held, "filed-above-contract");
            continue;
        }
        if source.as_deref() == Some("unknown") {
            hold(&mut held, "unknown-source");
            continue;
        }
        if let Some(reason) = provider_contract_veto(&evidence) {
            hold(&mut held, reason);
            continue;
        }
        let inner = proto
            .trim_end_matches(';')
            .rsplit_once('(')
            .map(|(_, rest)| rest.trim_end_matches(')').trim())
            .unwrap_or("");
        let mut parts: Vec<String> = if inner.is_empty() || inner == "void" {
            Vec::new()
        } else {
            inner.split(',').map(|p| p.trim().to_string()).collect()
        };
        if parts.len() as i64 != filed {
            hold(&mut held, "unparseable-filed-params");
            continue;
        }
        for i in filed..contract {
            parts.push(format!("DWORD a{i}"));
        }
        let ret = parse_prototype(proto.trim_end_matches(';'))
            .0
            .unwrap_or_else(|| "DWORD".to_string());
        let new_proto = format!("{ret} {key}({});", parts.join(", "));
        let tags = vec![
            "v5:source:provider-contract".to_string(),
            format!("provider-slot:{slot}"),
            format!("family-contract-gate:provider-argc-{filed}-to-{contract}"),
        ];
        let e = entry_mut(results, &mod_name, &key).unwrap();
        let mut ev = evidence_of(e);
        for tag in &tags {
            if !ev.contains(tag) {
                ev.push(tag.clone());
            }
        }
        e.set("prototype", Json::str(&new_proto));
        set_evidence(e, ev);
        // Record provenance sites (kind 11/12) in the
        // parallel field anchors::attach consumes.
        if let Some(sites) = contract_sites.get(slot.as_str()) {
            for site in sites {
                crate::trap::record_contract_site(
                    results, &mod_name, &key, site,
                );
            }
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_name)),
            ("export", Json::str(&key)),
            ("slot", Json::str(&slot)),
            ("old_prototype", Json::str(&proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", opt_str(&conf)),
            ("new_tier", opt_str(&conf)),
            (
                "tags_added",
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]));
    }
    (changes, held)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_interval_pass_through_may_be_residue() {
        // Explicit r0 only; r1/r2 pass-through: interval [1, 3].
        let args = vec![
            "arg1".to_string(),
            "arg1".to_string(),
            "arg2".to_string(),
            "load[arg0+0x44]".to_string(),
        ];
        assert_eq!(setup_interval(&args, 0, 0x44), (1, 3));
        // Shifted positions plus forwarded stack: point.
        let args = vec![
            "load[arg0+0xc]".to_string(),
            "arg1".to_string(),
            "arg2".to_string(),
            "arg3".to_string(),
        ];
        assert_eq!(setup_interval(&args, 5, 0x48), (9, 9));
    }

    #[test]
    fn slot_of_export_prefix_rules() {
        let slots: HashSet<&str> = ["CreateFileW", "Notify"].into_iter().collect();
        assert_eq!(
            slot_of_export("CreateFileW", &slots),
            Some(("CreateFileW", String::new()))
        );
        assert_eq!(
            slot_of_export("FSD_CreateFileW", &slots),
            Some(("CreateFileW", "FSD".to_string()))
        );
        assert_eq!(slot_of_export("MyCreateFileW", &slots), None);
        assert_eq!(slot_of_export("FSD_NotifyEx", &slots), None);
    }

    #[test]
    fn special_slot_base_names_and_shape() {
        assert_eq!(base_name("FSD_MountDisk"), "MountDisk");
        assert_eq!(base_name("FILTER_HookVolume"), "HookVolume");
        assert_eq!(base_name("HookVolume"), "HookVolume");
        let slots: HashSet<&str> = ["MountDisk", "HookVolume"].into_iter().collect();
        assert_eq!(
            slot_of_export("FSD_MountDisk", &slots),
            Some(("MountDisk", "FSD".to_string()))
        );
        assert_eq!(
            slot_of_export("HookVolume", &slots),
            Some(("HookVolume", String::new()))
        );
        // Slot range 0x10..0x9c (35 entries): the flanking
        // context fields are the shape; any other field, a
        // slot-range load, or unknown origin is not.
        assert!(provider_shape("arg1", 0x10, 35));
        assert!(provider_shape("load[arg0+0xc]", 0x10, 35));
        assert!(provider_shape("load[arg0+0x9c]", 0x10, 35));
        assert!(!provider_shape("load[arg0+0x8]", 0x10, 35));
        assert!(!provider_shape("load[arg0+0x10]", 0x10, 35));
        assert!(!provider_shape("load[arg0+0xa4]", 0x10, 35));
        assert!(!provider_shape("unknown:other", 0x10, 35));
        assert!(!provider_shape("arg0", 0x10, 35));
    }
}
