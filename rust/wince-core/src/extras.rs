//! Extra inference modules beyond the ROM TOC: port of
//! `collect_extra_modules` + `_nand_pe_shipped` and the
//! global-VA-map / CE-version construction in `run_inference`
//! (`extract/infer_run.py`).

use crate::callsites::export_key;
use crate::fat::{parse_mbr_partitions, FatVolume};
use crate::pe::parse_pe;
use crate::romimage::RomImage;
use std::collections::{HashMap, HashSet};

const NAND_PE_EXTENSIONS: [&str; 5] = [".exe", ".dll", ".cpl", ".ocx", ".drv"];
const NAND_FAT_TYPES: [u8; 5] = [0x0B, 0x0C, 0x0E, 0x06, 0x01];
const NAND_PE_TIMESTAMP_TOLERANCE_DAYS: i64 = 365;

#[derive(Debug, Clone)]
pub struct ExtraModule {
    pub name: String,
    pub pe: Vec<u8>,
    pub origin: &'static str,
    pub shipped: bool,
    pub exports: usize,
}

fn nand_pe_shipped(
    pe_timestamp: u32,
    pe_machine: u16,
    import_dlls_lower: &HashSet<String>,
    rom_machine: u16,
    rom_ts_min: u32,
    rom_ts_max: u32,
    rom_module_names_lower: &HashSet<String>,
) -> bool {
    if pe_machine != rom_machine {
        return false;
    }
    let hi = rom_ts_max as i64 + NAND_PE_TIMESTAMP_TOLERANCE_DAYS * 86400;
    if (pe_timestamp as i64) < rom_ts_min as i64 || pe_timestamp as i64 > hi {
        return false;
    }
    if import_dlls_lower.is_empty() {
        return false;
    }
    import_dlls_lower.is_subset(rom_module_names_lower)
}

/// `collect_extra_modules(emmc_path, rom)`.
pub fn collect_extra_modules(emmc_path: &str, rom: &RomImage) -> Vec<ExtraModule> {
    let mut extras: Vec<ExtraModule> = Vec::new();
    let rom_names: HashSet<String> =
        rom.modules.iter().map(|m| m.name.to_lowercase()).collect();
    let mut seen: HashSet<String> = rom_names.clone();
    // ROM-file PEs.
    let mut rom_file_pes: Vec<(&crate::romimage::RomFileEntry, usize)> = Vec::new();
    for f in &rom.files {
        if f.data.len() < 2 || &f.data[..2] != b"MZ" {
            continue;
        }
        if let Ok(pe) = parse_pe(&f.data) {
            rom_file_pes.push((f, pe.exports.len()));
        }
    }
    rom_file_pes.sort_by_key(|(f, _)| f.name.to_lowercase());
    for (f, n_exports) in rom_file_pes {
        if !seen.insert(f.name.to_lowercase()) {
            continue;
        }
        extras.push(ExtraModule {
            name: f.name.clone(),
            pe: f.data.clone(),
            origin: "rom-file",
            shipped: true,
            exports: n_exports,
        });
    }
    // NAND FAT PEs.
    let rom_pes: Vec<_> = rom
        .modules
        .iter()
        .filter_map(|m| parse_pe(&m.pe).ok())
        .collect();
    if rom_pes.is_empty() {
        return extras;
    }
    // Counter.most_common(1): highest count, first encountered wins ties.
    let mut machine_counts: Vec<(u16, usize)> = Vec::new();
    for pe in &rom_pes {
        match machine_counts.iter_mut().find(|(m, _)| *m == pe.machine) {
            Some((_, c)) => *c += 1,
            None => machine_counts.push((pe.machine, 1)),
        }
    }
    let rom_machine = machine_counts
        .iter()
        .fold(None::<(u16, usize)>, |best, (m, c)| match best {
            Some((_, bc)) if bc >= *c => best,
            _ => Some((*m, *c)),
        })
        .map(|(m, _)| m)
        .unwrap();
    let timestamps: Vec<u32> = rom_pes
        .iter()
        .map(|pe| pe.timestamp)
        .filter(|t| *t != 0)
        .collect();
    if timestamps.is_empty() {
        return extras;
    }
    let rom_ts_min = *timestamps.iter().min().unwrap();
    let rom_ts_max = *timestamps.iter().max().unwrap();
    let mut candidates: std::collections::BTreeMap<String, (String, Vec<u8>)> =
        Default::default();
    let parts = match parse_mbr_partitions(emmc_path) {
        Ok(p) => p,
        Err(_) => return extras,
    };
    for part in &parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        let mut vol = match FatVolume::open(emmc_path, part.offset_bytes(), part.index as i64) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let entries = match vol.walk() {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let suffix = match entry.path.rfind('.') {
                Some(i) => entry.path[i..].to_lowercase(),
                None => String::new(),
            };
            if !NAND_PE_EXTENSIONS.contains(&suffix.as_str()) {
                continue;
            }
            let key = entry.path.to_lowercase();
            if candidates.contains_key(&key) {
                continue;
            }
            if let Ok(data) = vol.read_file(&entry) {
                candidates.insert(key, (entry.path.clone(), data));
            }
        }
    }
    for (_key, (path, data)) in candidates {
        let base = path.rsplit('\\').next().unwrap_or(&path).to_string();
        let pe = match parse_pe(&data) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let import_dlls: HashSet<String> =
            pe.imports.iter().map(|i| i.dll.to_lowercase()).collect();
        let shipped = nand_pe_shipped(
            pe.timestamp,
            pe.machine,
            &import_dlls,
            rom_machine,
            rom_ts_min,
            rom_ts_max,
            &rom_names,
        );
        let name = if !pe.exports.is_empty() {
            if !seen.insert(base.to_lowercase()) {
                continue;
            }
            base
        } else {
            format!("\\NAND{path}")
        };
        extras.push(ExtraModule {
            name,
            exports: pe.exports.len(),
            pe: data,
            origin: "nand-fat",
            shipped,
        });
    }
    extras
}

/// Global VA map + modal CE version, as `run_inference` builds them:
/// ROM exports overwrite in module order; shipped record-adding
/// extras join without overwriting.
pub fn global_va_map_and_ce_version(
    rom: &RomImage,
    extras: &[ExtraModule],
) -> (HashMap<i64, (String, String)>, Option<(u16, u16)>) {
    let mut map: HashMap<i64, (String, String)> = HashMap::new();
    let mut versions: Vec<((u16, u16), usize)> = Vec::new();
    for m in &rom.modules {
        let pe = match parse_pe(&m.pe) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let v = (pe.subsystem_major, pe.subsystem_minor);
        match versions.iter_mut().find(|(x, _)| *x == v) {
            Some((_, c)) => *c += 1,
            None => versions.push((v, 1)),
        }
        for e in &pe.exports {
            if e.forwarder.is_none() {
                let va = pe.image_base.wrapping_add(e.rva & !1) as i64;
                map.insert(va, (m.name.to_lowercase(), export_key(e)));
            }
        }
    }
    let ce_version = versions
        .iter()
        .fold(None::<((u16, u16), usize)>, |best, (v, c)| match best {
            Some((_, bc)) if bc >= *c => best,
            _ => Some((*v, *c)),
        })
        .map(|(v, _)| v);
    for ex in extras {
        if ex.exports == 0 || !ex.shipped {
            continue;
        }
        let pe = match parse_pe(&ex.pe) {
            Ok(p) => p,
            Err(_) => continue,
        };
        for e in &pe.exports {
            if e.forwarder.is_none() {
                let va = pe.image_base.wrapping_add(e.rva & !1) as i64;
                map.entry(va)
                    .or_insert_with(|| (ex.name.to_lowercase(), export_key(e)));
            }
        }
    }
    (map, ce_version)
}
