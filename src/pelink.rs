//! Minimal PE linker: Rust port of `sdk/pelink.py`.
//!
//! Links one ELF32-ARM object into a WinCE PE, resolving import
//! ordinals from the generated kit's def/ directory (never from a
//! baked-in table).

use crate::model::Json;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const SECT_ALIGN: u32 = 4096;
pub const FILE_ALIGN: u32 = 512;

fn read_text_lossy(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn load_def_ordinals(
    def_path: &str,
) -> Result<HashMap<String, u32>, String> {
    let text = read_text_lossy(Path::new(def_path))?;
    let mut ordinals: HashMap<String, u32> = HashMap::new();
    let mut in_exports = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "EXPORTS" {
            in_exports = true;
            continue;
        }
        if !in_exports || line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1].starts_with('@') {
            let ordinal: u32 = match parts[1][1..].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            if !parts.contains(&"NONAME") {
                ordinals.insert(parts[0].to_string(), ordinal);
            } else if !is_ordinal_placeholder(parts[0]) {
                ordinals.insert(parts[0].to_string(), ordinal);
            }
        }
    }
    Ok(ordinals)
}

fn is_ordinal_placeholder(name: &str) -> bool {
    name.strip_prefix("Ordinal_")
        .map(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false)
}

fn def_dll_name(def_path: &Path) -> Result<String, String> {
    let text = read_text_lossy(def_path)?;
    let mut lib: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("; Path:") {
            let tail = line.rsplit('\\').next().unwrap_or("").trim();
            if tail.to_lowercase().ends_with(".dll") {
                return Ok(tail.to_string());
            }
        } else if line.starts_with("LIBRARY") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                lib = Some(parts[1].to_string());
            }
        } else if line == "EXPORTS" {
            break;
        }
    }
    if let Some(lib) = lib {
        return Ok(format!("{lib}.dll"));
    }
    let stem = def_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(format!("{stem}.dll"))
}

/// `(resolved, per_dll, ambiguous)`; insertion order of `resolved`
/// follows first-seen owner order like the Python dict.
pub struct DefMap {
    pub resolved: Vec<(String, (String, u32))>,
    pub per_dll: HashMap<String, HashMap<String, u32>>,
    pub ambiguous: HashMap<String, Vec<String>>,
}

impl DefMap {
    pub fn resolved_get(&self, name: &str) -> Option<&(String, u32)> {
        self.resolved
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    }
}

pub fn load_def_map(
    def_dir: &str,
    preferred_dll: Option<&str>,
) -> Result<DefMap, String> {
    let mut def_paths: Vec<std::path::PathBuf> =
        std::fs::read_dir(def_dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|e| e == "def").unwrap_or(false))
            .collect();
    def_paths.sort();
    let mut per_dll: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let mut owners: Vec<(String, Vec<String>)> = Vec::new();
    for path in &def_paths {
        let base = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if base.starts_with("k.") {
            continue;
        }
        let dll = def_dll_name(path)?;
        let ords = load_def_ordinals(&path.to_string_lossy())?;
        // Python iterates the ordinals dict in file order; keep a
        // deterministic order by re-reading names in file order.
        let ordered_names = def_export_names_in_order(path)?;
        let entry = per_dll.entry(dll.clone()).or_default();
        for (name, ordinal) in &ords {
            entry.insert(name.clone(), *ordinal);
        }
        for name in ordered_names {
            if !ords.contains_key(&name) {
                continue;
            }
            match owners.iter_mut().find(|(n, _)| *n == name) {
                Some((_, dlls)) => {
                    if !dlls.contains(&dll) {
                        dlls.push(dll.clone());
                    }
                }
                None => owners.push((name, vec![dll.clone()])),
            }
        }
    }
    let preferred: Option<String> = match preferred_dll {
        Some(pref) => {
            let matches: Vec<String> = per_dll
                .keys()
                .filter(|d| d.to_lowercase() == pref.to_lowercase())
                .cloned()
                .collect();
            if matches.is_empty() {
                return Err(format!(
                    "--preferred-dll {pref}: no such DLL in --def-dir {def_dir}"
                ));
            }
            // Python picks matches[0] from dict order; per_dll
            // insertion order is def-file order, approximated here
            // by sorted order for determinism.
            let mut matches = matches;
            matches.sort();
            Some(matches.into_iter().next().unwrap())
        }
        None => None,
    };
    let mut resolved: Vec<(String, (String, u32))> = Vec::new();
    let mut ambiguous: HashMap<String, Vec<String>> = HashMap::new();
    for (name, dlls) in &owners {
        let chosen = if let Some(pref) = &preferred {
            if dlls.contains(pref) {
                pref.clone()
            } else if dlls.len() == 1 {
                dlls[0].clone()
            } else {
                dlls.iter().min().unwrap().clone()
            }
        } else if dlls.len() == 1 {
            dlls[0].clone()
        } else {
            dlls.iter().min().unwrap().clone()
        };
        let ordinal = per_dll[&chosen][name];
        resolved.push((name.clone(), (chosen, ordinal)));
        if dlls.len() > 1
            && !preferred
                .as_ref()
                .map(|p| dlls.contains(p))
                .unwrap_or(false)
        {
            let mut sorted = dlls.clone();
            sorted.sort();
            ambiguous.insert(name.clone(), sorted);
        }
    }
    Ok(DefMap {
        resolved,
        per_dll,
        ambiguous,
    })
}

fn def_export_names_in_order(path: &Path) -> Result<Vec<String>, String> {
    let text = read_text_lossy(path)?;
    let mut names = Vec::new();
    let mut in_exports = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "EXPORTS" {
            in_exports = true;
            continue;
        }
        if !in_exports || line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1].starts_with('@') {
            names.push(parts[0].to_string());
        }
    }
    Ok(names)
}

fn align(v: u32, a: u32) -> u32 {
    (v + a - 1) / a * a
}

#[derive(Debug, Clone)]
struct ElfSection {
    name: u32,
    typ: u32,
    #[allow(dead_code)]
    flags: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    align: u32,
    data: Vec<u8>,
    sname: String,
}

#[derive(Debug, Clone)]
struct ElfSymbol {
    name: String,
    value: u32,
    bind: u8,
    typ: u8,
    shndx: u16,
}

fn u16le(data: &[u8], off: usize) -> Result<u16, String> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| format!("truncated read at {off:#x}"))
}

fn u32le(data: &[u8], off: usize) -> Result<u32, String> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| format!("truncated read at {off:#x}"))
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub struct LinkOptions {
    pub dll: bool,
    pub entry_sym: String,
    pub export_names: Vec<String>,
    pub base: u32,
    pub def_dir: Option<String>,
    pub dll_overrides: HashMap<String, String>,
    pub preferred_dll: Option<String>,
}

impl Default for LinkOptions {
    fn default() -> Self {
        LinkOptions {
            dll: false,
            entry_sym: "WinMain".into(),
            export_names: Vec::new(),
            base: 65536,
            def_dir: None,
            dll_overrides: HashMap::new(),
            preferred_dll: None,
        }
    }
}

pub fn link(
    obj_path: &str,
    out_path: &str,
    opts: &LinkOptions,
) -> Result<Json, String> {
    let def_dir = opts.def_dir.as_deref().ok_or(
        "--def-dir is required (ordinals come from the generated kit, never from a baked-in table)",
    )?;
    let def_map = load_def_map(def_dir, opts.preferred_dll.as_deref())?;
    let d = std::fs::read(obj_path).map_err(|e| e.to_string())?;
    if d.len() < 52 || &d[..4] != b"\x7fELF" || d[4] != 1 {
        return Err("not an ELF32 object".into());
    }
    let e_shoff = u32le(&d, 32)? as usize;
    let e_shentsize = u16le(&d, 46)? as usize;
    let e_shnum = u16le(&d, 48)? as usize;
    let e_shstrndx = u16le(&d, 50)? as usize;
    let mut secs: Vec<ElfSection> = Vec::new();
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let name = u32le(&d, off)?;
        let typ = u32le(&d, off + 4)?;
        let flags = u32le(&d, off + 8)?;
        let offset = u32le(&d, off + 16)?;
        let size = u32le(&d, off + 20)?;
        let link = u32le(&d, off + 24)?;
        let info = u32le(&d, off + 28)?;
        let align_v = u32le(&d, off + 32)?;
        let data = d
            .get(offset as usize..(offset + size) as usize)
            .unwrap_or(&[])
            .to_vec();
        secs.push(ElfSection {
            name,
            typ,
            flags,
            offset,
            size,
            link,
            info,
            align: align_v,
            data,
            sname: String::new(),
        });
    }
    let shstr = secs
        .get(e_shstrndx)
        .map(|s| s.data.clone())
        .unwrap_or_default();
    let cstr = |table: &[u8], off: u32| -> String {
        let start = off as usize;
        if start >= table.len() {
            return String::new();
        }
        let end = table[start..]
            .iter()
            .position(|b| *b == 0)
            .map(|p| start + p)
            .unwrap_or(table.len());
        String::from_utf8_lossy(&table[start..end]).into_owned()
    };
    for s in secs.iter_mut() {
        s.sname = cstr(&shstr, s.name);
    }
    let symsec_idx = secs
        .iter()
        .position(|s| s.typ == 2)
        .ok_or("no symbol table section")?;
    let strsec = secs[secs[symsec_idx].link as usize].data.clone();
    let symsec_data = secs[symsec_idx].data.clone();
    let symsec_size = secs[symsec_idx].size as usize;
    let mut syms: Vec<ElfSymbol> = Vec::new();
    for i in 0..symsec_size / 16 {
        let off = i * 16;
        let name = u32le(&symsec_data, off)?;
        let value = u32le(&symsec_data, off + 4)?;
        let info = *symsec_data.get(off + 12).unwrap_or(&0);
        let shndx = u16le(&symsec_data, off + 14)?;
        syms.push(ElfSymbol {
            name: if name != 0 {
                cstr(&strsec, name)
            } else {
                String::new()
            },
            value,
            bind: info >> 4,
            typ: info & 15,
            shndx,
        });
    }
    let _ = syms.iter().map(|s| s.bind).collect::<Vec<_>>();
    let sym_by_name: HashMap<String, usize> = syms
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.name.is_empty())
        .map(|(i, s)| (s.name.clone(), i))
        .collect();
    let text_idx = secs
        .iter()
        .position(|s| s.sname == ".text")
        .ok_or("no .text section")?;
    let ro_indices: Vec<usize> = secs
        .iter()
        .enumerate()
        .filter(|(_, s)| s.sname.starts_with(".rodata"))
        .map(|(i, _)| i)
        .collect();
    let data_idx = secs
        .iter()
        .position(|s| s.sname == ".data" && s.typ == 1);
    let bss_idx = secs.iter().position(|s| s.sname == ".bss");
    let mut imports: Vec<String> = Vec::new();
    for s in &syms {
        if s.shndx == 0 && !s.name.is_empty() && !imports.contains(&s.name) {
            imports.push(s.name.clone());
        }
    }
    let mut import_dll: HashMap<String, (String, u32)> = HashMap::new();
    for f in &imports {
        if let Some(want) = opts.dll_overrides.get(f) {
            let ordinal = def_map
                .per_dll
                .get(want)
                .and_then(|m| m.get(f))
                .copied();
            match ordinal {
                Some(ordinal) => {
                    import_dll.insert(f.clone(), (want.clone(), ordinal));
                    continue;
                }
                None => {
                    return Err(format!(
                        "dll-override {f}={want}: {want} has no export {f} in --def-dir {def_dir}"
                    ))
                }
            }
        }
        let resolved = match def_map.resolved_get(f) {
            Some(r) => r.clone(),
            None => {
                return Err(format!(
                    "no ordinal known for import {f} (not in any .def under {def_dir})"
                ))
            }
        };
        if let Some(owners) = def_map.ambiguous.get(f) {
            return Err(format!(
                "ambiguous import {f}: owned by {} — pass --dll-override {f}=<DLL.dll> to choose",
                owners.join(", ")
            ));
        }
        import_dll.insert(f.clone(), resolved);
    }
    let mut dll_groups: Vec<(String, Vec<String>)> = Vec::new();
    for f in &imports {
        let dllname = import_dll[f].0.clone();
        match dll_groups.iter_mut().find(|(d, _)| *d == dllname) {
            Some((_, list)) => list.push(f.clone()),
            None => dll_groups.push((dllname, vec![f.clone()])),
        }
    }
    let pref = opts.preferred_dll.as_ref().map(|p| p.to_lowercase());
    dll_groups.sort_by(|a, b| {
        let key = |g: &(String, Vec<String>)| {
            if pref
                .as_ref()
                .map(|p| g.0.to_lowercase() == *p)
                .unwrap_or(false)
            {
                (0, String::new())
            } else {
                (1, g.0.to_lowercase())
            }
        };
        key(a).cmp(&key(b))
    });
    let seen_dll: HashMap<String, Vec<String>> = dll_groups
        .iter()
        .map(|(d, list)| (d.clone(), list.clone()))
        .collect();
    let mut text_data = secs[text_idx].data.clone();
    let thunk_size = imports.len() as u32 * 16;
    let mut rva = SECT_ALIGN;
    let place = |size: u32, rva: &mut u32| -> u32 {
        let r = *rva;
        *rva += align(size.max(1), SECT_ALIGN);
        r
    };
    let text_rva = place(text_data.len() as u32 + thunk_size, &mut rva);
    let mut ro_off: HashMap<usize, usize> = HashMap::new();
    let mut blob: Vec<u8> = Vec::new();
    for idx in &ro_indices {
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        ro_off.insert(*idx, blob.len());
        blob.extend_from_slice(&secs[*idx].data);
    }
    let rodata_rva = if ro_indices.is_empty() {
        None
    } else {
        Some(place(blob.len() as u32, &mut rva))
    };
    let mut data_blob: Vec<u8> = data_idx
        .map(|i| secs[i].data.clone())
        .unwrap_or_default();
    let bss_size = bss_idx.map(|i| secs[i].size).unwrap_or(0);
    let bss_align = bss_idx.map(|i| secs[i].align.max(1)).unwrap_or(1);
    let data_vsize = align(data_blob.len() as u32, bss_align) + bss_size;
    let data_rva = if data_idx.is_some() || bss_idx.is_some() {
        Some(place(data_vsize, &mut rva))
    } else {
        None
    };
    let n_dll = dll_groups.len();
    let idata_rva = rva;
    let desc_rva = idata_rva;
    let mut p = desc_rva + 20 * (n_dll as u32 + 1);
    let mut group_rvas: Vec<(String, u32, u32, u32)> = Vec::new();
    for (dll, gsyms) in &dll_groups {
        let ilt_rva = p;
        p += 4 * (gsyms.len() as u32 + 1);
        let iat_rva = p;
        p += 4 * (gsyms.len() as u32 + 1);
        let name_rva = p;
        p += dll.len() as u32 + 1;
        if p % 4 != 0 {
            p += 4 - p % 4;
        }
        group_rvas.push((dll.clone(), ilt_rva, iat_rva, name_rva));
    }
    let idata_size = p - idata_rva;
    rva += align(idata_size, SECT_ALIGN);
    let mut edata_rva = 0u32;
    let mut edata_size = 0u32;
    let mut exp_syms: Vec<String> = Vec::new();
    if !opts.export_names.is_empty() {
        for nm in &opts.export_names {
            match sym_by_name.get(nm) {
                Some(idx) if syms[*idx].shndx != 0 => exp_syms.push(nm.clone()),
                _ => return Err(format!("export {nm} not defined")),
            }
        }
        let ne = exp_syms.len() as u32;
        edata_rva = rva;
        let mut q = edata_rva + 40 + 8 * ne + 2 * ne;
        let dllnm_len = Path::new(out_path)
            .file_name()
            .map(|s| s.len())
            .unwrap_or(0) as u32
            + 1;
        q += dllnm_len;
        for nm in &exp_syms {
            q += nm.len() as u32 + 1;
        }
        edata_size = q - edata_rva;
        rva += align(edata_size, SECT_ALIGN);
    }
    let mut size_of_image = rva;
    let mut sec_rva: HashMap<usize, u32> = HashMap::new();
    sec_rva.insert(text_idx, text_rva);
    for (idx, off) in &ro_off {
        sec_rva.insert(*idx, rodata_rva.unwrap() + *off as u32);
    }
    if let Some(idx) = data_idx {
        sec_rva.insert(idx, data_rva.unwrap());
    }
    if let Some(idx) = bss_idx {
        if let Some(drva) = data_rva {
            if drva != 0 {
                sec_rva.insert(
                    idx,
                    drva + align(data_blob.len() as u32, bss_align),
                );
            }
        }
    }
    let mut thunk_va: HashMap<String, u32> = HashMap::new();
    let mut tp = text_rva + text_data.len() as u32;
    if tp % 4 != 0 {
        tp += 4 - tp % 4;
    }
    for f in &imports {
        thunk_va.insert(f.clone(), tp);
        tp += 16;
    }
    let mut iat_va: HashMap<String, u32> = HashMap::new();
    for (dll, _ilt, iat, _name) in &group_rvas {
        for (i, f) in seen_dll[dll].iter().enumerate() {
            iat_va.insert(f.clone(), iat + 4 * i as u32);
        }
    }
    let base = opts.base;
    let sym_va = |s: &ElfSymbol,
                  sec_rva: &HashMap<usize, u32>,
                  thunk_va: &HashMap<String, u32>|
     -> Result<u32, String> {
        if s.shndx == 0 {
            return Ok(base.wrapping_add(
                *thunk_va.get(&s.name).ok_or("unknown thunk")?,
            ));
        }
        let section_rva = *sec_rva
            .get(&(s.shndx as usize))
            .ok_or("symbol section has no RVA")?;
        if s.typ == 3 {
            return Ok(base.wrapping_add(section_rva));
        }
        Ok(base.wrapping_add(section_rva).wrapping_add(s.value))
    };
    let mut reloc_sites: Vec<u32> = Vec::new();
    // Relocations.
    let apply_relocs = |sec_indices: &HashSet<usize>,
                        buf: &mut Vec<u8>,
                        buf_rva: u32,
                        is_text: bool,
                        secs: &[ElfSection],
                        syms: &[ElfSymbol],
                        sec_rva: &HashMap<usize, u32>,
                        thunk_va: &HashMap<String, u32>,
                        ro_off: &HashMap<usize, usize>,
                        reloc_sites: &mut Vec<u32>|
     -> Result<(), String> {
        for s in secs {
            if s.typ != 9 {
                continue;
            }
            let tgt_idx = s.info as usize;
            if !sec_indices.contains(&tgt_idx) {
                continue;
            }
            let base_off = if !is_text {
                ro_off.get(&tgt_idx).copied().unwrap_or(0)
            } else {
                0
            };
            for j in 0..(s.size as usize / 8) {
                let off = u32le(&s.data, j * 8)? as usize;
                let inf = u32le(&s.data, j * 8 + 4)?;
                let sym = &syms[(inf >> 8) as usize];
                let typ = inf & 255;
                let sym_addr = sym_va(sym, sec_rva, thunk_va)?;
                let site_rva = buf_rva + base_off as u32 + off as u32;
                if typ == 2 {
                    let a = u32le(buf, base_off + off)?;
                    put_u32(
                        buf,
                        base_off + off,
                        sym_addr.wrapping_add(a),
                    );
                    reloc_sites.push(site_rva);
                } else if (typ == 28 || typ == 29) && is_text {
                    let w = u32le(buf, base_off + off)?;
                    let mut imm = (w & 0x00FF_FFFF) as i64;
                    if imm & 0x0080_0000 != 0 {
                        imm -= 1 << 24;
                    }
                    let addend = (imm << 2) + 8;
                    let place_addr = base as i64 + site_rva as i64;
                    let delta = sym_addr as i64 + addend - place_addr - 8;
                    if delta % 4 != 0
                        || !(-(1i64 << 23)..(1i64 << 23)).contains(&(delta / 4))
                    {
                        return Err(format!(
                            "CALL reloc out of range for {}",
                            sym.name
                        ));
                    }
                    let newimm = (delta / 4) as u32;
                    put_u32(
                        buf,
                        base_off + off,
                        (w & 0xFF00_0000) | (newimm & 0x00FF_FFFF),
                    );
                } else {
                    return Err(format!(
                        "unhandled reloc type {typ} at {off:#x}"
                    ));
                }
            }
        }
        Ok(())
    };
    apply_relocs(
        &HashSet::from([text_idx]),
        &mut text_data,
        text_rva,
        true,
        &secs,
        &syms,
        &sec_rva,
        &thunk_va,
        &ro_off,
        &mut reloc_sites,
    )?;
    if !ro_indices.is_empty() {
        apply_relocs(
            &ro_off.keys().copied().collect(),
            &mut blob,
            rodata_rva.unwrap(),
            false,
            &secs,
            &syms,
            &sec_rva,
            &thunk_va,
            &ro_off,
            &mut reloc_sites,
        )?;
    }
    if let Some(idx) = data_idx {
        apply_relocs(
            &HashSet::from([idx]),
            &mut data_blob,
            data_rva.unwrap(),
            false,
            &secs,
            &syms,
            &sec_rva,
            &thunk_va,
            &ro_off,
            &mut reloc_sites,
        )?;
    }
    while text_data.len() % 4 != 0 {
        text_data.push(0);
    }
    let mut thunk_bytes: Vec<u8> = Vec::new();
    for f in &imports {
        reloc_sites.push(thunk_va[f] + 12);
        for word in [
            3852451844u32,
            3852255232,
            3778019100,
            base.wrapping_add(iat_va[f]),
        ] {
            thunk_bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    let pad_to = if imports.is_empty() {
        text_data.len()
    } else {
        (thunk_va[&imports[0]] - text_rva) as usize
    };
    let mut text_full = text_data.clone();
    text_full.resize(pad_to, 0);
    text_full.extend_from_slice(&thunk_bytes);
    let mut idata: Vec<u8> = Vec::new();
    for (_dll, ilt_rva, iat_rva, name_rva) in &group_rvas {
        for word in [*ilt_rva, 0, 0, *name_rva, *iat_rva] {
            idata.extend_from_slice(&word.to_le_bytes());
        }
    }
    idata.extend(vec![0u8; 20]);
    for (dll, _ilt, _iat, _name) in &group_rvas {
        let gsyms = &seen_dll[dll];
        let mut ilt: Vec<u8> = Vec::new();
        for f in gsyms {
            ilt.extend_from_slice(
                &(0x8000_0000u32 | import_dll[f].1).to_le_bytes(),
            );
        }
        ilt.extend_from_slice(&[0, 0, 0, 0]);
        idata.extend_from_slice(&ilt);
        idata.extend_from_slice(&ilt);
        idata.extend_from_slice(dll.as_bytes());
        idata.push(0);
        while idata.len() % 4 != 0 {
            idata.push(0);
        }
    }
    debug_assert_eq!(idata.len() as u32, idata_size);
    let mut edata: Vec<u8> = Vec::new();
    if !opts.export_names.is_empty() {
        let ne = exp_syms.len() as u32;
        let eat_rva = edata_rva + 40;
        let enpt_rva = eat_rva + 4 * ne;
        let eot_rva = enpt_rva + 4 * ne;
        let names_rva = eot_rva + 2 * ne;
        let dllnm = format!(
            "{}\0",
            Path::new(out_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        for word in [
            0, 0, 0, 0, names_rva, 1, ne, ne, eat_rva, enpt_rva, eot_rva,
        ] {
            // struct '<IIHHIIIIIII': two u32, two u16, seven u32.
            // The word list above maps 1:1 except words 2,3 are u16.
            let _ = word;
        }
        edata.extend_from_slice(&0u32.to_le_bytes());
        edata.extend_from_slice(&0u32.to_le_bytes());
        edata.extend_from_slice(&0u16.to_le_bytes());
        edata.extend_from_slice(&0u16.to_le_bytes());
        for word in [names_rva, 1, ne, ne, eat_rva, enpt_rva, eot_rva] {
            edata.extend_from_slice(&word.to_le_bytes());
        }
        let mut name_ptrs: Vec<u32> = Vec::new();
        let mut cur = names_rva + dllnm.len() as u32;
        for nm in &exp_syms {
            name_ptrs.push(cur);
            cur += nm.len() as u32 + 1;
        }
        for nm in &exp_syms {
            let s = &syms[sym_by_name[nm]];
            edata.extend_from_slice(
                &(sec_rva[&(s.shndx as usize)] + s.value).to_le_bytes(),
            );
        }
        for ptr in &name_ptrs {
            edata.extend_from_slice(&ptr.to_le_bytes());
        }
        for k in 0..ne {
            edata.extend_from_slice(&(k as u16).to_le_bytes());
        }
        edata.extend_from_slice(dllnm.as_bytes());
        for nm in &exp_syms {
            edata.extend_from_slice(nm.as_bytes());
            edata.push(0);
        }
        debug_assert_eq!(edata.len() as u32, edata_size);
    }
    let mut reloc: Vec<u8> = Vec::new();
    let mut reloc_rva = 0u32;
    if !reloc_sites.is_empty() {
        reloc_rva = rva;
        let mut sites: Vec<u32> = reloc_sites.clone();
        sites.sort_unstable();
        sites.dedup();
        let mut pages: Vec<(u32, Vec<u32>)> = Vec::new();
        for site in sites {
            let page = site & !4095;
            match pages.iter_mut().find(|(p, _)| *p == page) {
                Some((_, offs)) => offs.push(site & 4095),
                None => pages.push((page, vec![site & 4095])),
            }
        }
        pages.sort_by_key(|(p, _)| *p);
        for (page, mut offs) in pages {
            offs.sort_unstable();
            let pad = offs.len() % 2;
            reloc.extend_from_slice(&page.to_le_bytes());
            reloc.extend_from_slice(
                &(8 + 2 * (offs.len() + pad) as u32).to_le_bytes(),
            );
            for off in &offs {
                reloc.extend_from_slice(
                    &((3u16 << 12) | *off as u16).to_le_bytes(),
                );
            }
            if pad != 0 {
                reloc.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        rva += align(reloc.len() as u32, SECT_ALIGN);
        size_of_image = rva;
    }
    let esym_idx = *sym_by_name
        .get(&opts.entry_sym)
        .ok_or_else(|| format!("entry symbol {} not defined", opts.entry_sym))?;
    let esym = &syms[esym_idx];
    let entry_rva = sec_rva[&(esym.shndx as usize)] + esym.value;
    if entry_rva % 2 != 0 {
        return Err(
            "entry point is not ARM-state (compile -marm)".into(),
        );
    }
    let mut out_secs: Vec<(&[u8], u32, u32, u32)> =
        vec![(b".text", text_rva, text_full.len() as u32, 1615855648)];
    if !ro_indices.is_empty() {
        out_secs.push((
            b".rdata",
            rodata_rva.unwrap(),
            blob.len() as u32,
            1076887616,
        ));
    }
    if let Some(drva) = data_rva {
        out_secs.push((b".data", drva, data_vsize, 3224371328));
    }
    out_secs.push((b".idata", idata_rva, idata_size, 3224371264));
    if !opts.export_names.is_empty() {
        out_secs.push((b".edata", edata_rva, edata_size, 1076887616));
    }
    if reloc_rva != 0 {
        out_secs.push((
            b".reloc",
            reloc_rva,
            reloc.len() as u32,
            1107296320,
        ));
    }
    let chars: u16 = if opts.dll { 8451 } else { 259 };
    let mut hdr = vec![0u8; 1024];
    hdr[0] = b'M';
    hdr[1] = b'Z';
    put_u32(&mut hdr, 60, 128);
    hdr[128..132].copy_from_slice(b"PE\0\0");
    // COFF header at 132.
    put_u16(&mut hdr, 132, 450);
    put_u16(&mut hdr, 134, out_secs.len() as u16);
    put_u32(&mut hdr, 136, 0);
    put_u32(&mut hdr, 140, 0);
    put_u32(&mut hdr, 144, 0);
    put_u16(&mut hdr, 148, 224);
    put_u16(&mut hdr, 150, chars);
    let o = 152usize;
    let code_size = text_full.len() as u32;
    let init_data = (if ro_indices.is_empty() {
        0
    } else {
        blob.len() as u32
    }) + idata_size
        + edata_size
        + data_blob.len() as u32;
    // Optional header: '<HBB' + 9I + 6H + 4I + 2H + 6I = 96 bytes.
    put_u16(&mut hdr, o, 267);
    hdr[o + 2] = 11;
    hdr[o + 3] = 1;
    let opt_words: [u32; 9] = [
        code_size,
        init_data,
        data_vsize,
        entry_rva,
        text_rva,
        rodata_rva.unwrap_or(idata_rva),
        base,
        SECT_ALIGN,
        FILE_ALIGN,
    ];
    for (i, word) in opt_words.iter().enumerate() {
        put_u32(&mut hdr, o + 4 + i * 4, *word);
    }
    let opt_shorts: [u16; 6] = [4, 0, 0, 0, 6, 0];
    for (i, word) in opt_shorts.iter().enumerate() {
        put_u16(&mut hdr, o + 40 + i * 2, *word);
    }
    let opt_words2: [u32; 4] = [0, size_of_image, 1024, 0];
    for (i, word) in opt_words2.iter().enumerate() {
        put_u32(&mut hdr, o + 52 + i * 4, *word);
    }
    put_u16(&mut hdr, o + 68, 9);
    put_u16(&mut hdr, o + 70, 0);
    let opt_words3: [u32; 6] = [65536, 4096, 1048576, 4096, 0, 16];
    for (i, word) in opt_words3.iter().enumerate() {
        put_u32(&mut hdr, o + 72 + i * 4, *word);
    }
    let dd = o + 96;
    if !opts.export_names.is_empty() {
        put_u32(&mut hdr, dd, edata_rva);
        put_u32(&mut hdr, dd + 4, edata_size);
    }
    put_u32(&mut hdr, dd + 8, idata_rva);
    put_u32(&mut hdr, dd + 12, 20 * (dll_groups.len() as u32 + 1));
    if reloc_rva != 0 {
        put_u32(&mut hdr, dd + 40, reloc_rva);
        put_u32(&mut hdr, dd + 44, reloc.len() as u32);
    }
    let mut sp = dd + 128;
    let mut file_off = 1024u32;
    let mut rawmap: HashMap<u32, Vec<u8>> = HashMap::new();
    rawmap.insert(text_rva, text_full.clone());
    rawmap.insert(idata_rva, idata.clone());
    if !ro_indices.is_empty() {
        rawmap.insert(rodata_rva.unwrap(), blob.clone());
    }
    if let Some(drva) = data_rva {
        rawmap.insert(
            drva,
            if data_blob.is_empty() {
                vec![0u8; data_vsize as usize]
            } else {
                data_blob.clone()
            },
        );
    }
    if !opts.export_names.is_empty() {
        rawmap.insert(edata_rva, edata.clone());
    }
    if reloc_rva != 0 {
        rawmap.insert(reloc_rva, reloc.clone());
    }
    let mut sec_blobs: Vec<(u32, Vec<u8>, u32)> = Vec::new();
    for (name, vrva, vsz, ch) in &out_secs {
        let raw = rawmap[vrva].clone();
        let rawsz = align(raw.len() as u32, FILE_ALIGN);
        let mut name8 = [0u8; 8];
        name8[..name.len().min(8)]
            .copy_from_slice(&name[..name.len().min(8)]);
        hdr[sp..sp + 8].copy_from_slice(&name8);
        put_u32(&mut hdr, sp + 8, *vsz);
        put_u32(&mut hdr, sp + 12, *vrva);
        put_u32(&mut hdr, sp + 16, rawsz);
        put_u32(&mut hdr, sp + 20, file_off);
        put_u32(&mut hdr, sp + 24, 0);
        put_u32(&mut hdr, sp + 28, 0);
        put_u16(&mut hdr, sp + 32, 0);
        put_u16(&mut hdr, sp + 34, 0);
        put_u32(&mut hdr, sp + 36, *ch);
        sec_blobs.push((file_off, raw, rawsz));
        file_off += rawsz;
        sp += 40;
    }
    let mut out = hdr;
    for (foff, raw, rawsz) in &sec_blobs {
        assert!(out.len() <= *foff as usize);
        out.resize(*foff as usize, 0);
        out.extend_from_slice(raw);
        out.resize(*foff as usize + *rawsz as usize, 0);
    }
    std::fs::write(out_path, &out).map_err(|e| e.to_string())?;
    let imports_json = Json::Obj(
        imports
            .iter()
            .map(|f| {
                (
                    f.clone(),
                    Json::Str(format!(
                        "{:#x}",
                        base.wrapping_add(thunk_va[f])
                    )),
                )
            })
            .collect(),
    );
    std::fs::write(
        format!("{out_path}.imports.json"),
        imports_json.to_pretty(false, true),
    )
    .map_err(|e| e.to_string())?;
    let unique_relocs: HashSet<u32> = reloc_sites.iter().copied().collect();
    let map_info = Json::Obj(vec![
        (
            "entry".into(),
            Json::Str(format!("{:#x}", base.wrapping_add(entry_rva))),
        ),
        ("entry_sym".into(), Json::Str(opts.entry_sym.clone())),
        ("base".into(), Json::Str(format!("{base:#x}"))),
        ("dll".into(), Json::Bool(opts.dll)),
        (
            "exports".into(),
            Json::Arr(
                opts.export_names
                    .iter()
                    .map(|e| Json::Str(e.clone()))
                    .collect(),
            ),
        ),
        ("text_rva".into(), Json::Str(format!("{text_rva:#x}"))),
        (
            "size_of_image".into(),
            Json::Str(format!("{size_of_image:#x}")),
        ),
        (
            "reloc_sites".into(),
            Json::int(unique_relocs.len() as i64),
        ),
        (
            "import_dlls".into(),
            Json::Obj(
                imports
                    .iter()
                    .map(|f| {
                        (
                            f.clone(),
                            Json::Arr(vec![
                                Json::Str(import_dll[f].0.clone()),
                                Json::int(import_dll[f].1 as i64),
                            ]),
                        )
                    })
                    .collect(),
            ),
        ),
    ]);
    std::fs::write(
        format!("{out_path}.map.json"),
        map_info.to_pretty(false, true),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "wrote {out_path}: {} bytes, entry={:#x}, imports={}, exports={}, relocs={}",
        out.len(),
        base.wrapping_add(entry_rva),
        imports.len(),
        opts.export_names.len(),
        unique_relocs.len()
    );
    Ok(map_info)
}
