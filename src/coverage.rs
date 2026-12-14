//! Exhaustive binary coverage (ROUND 4, workstream E2).
//!
//! Covers EVERY binary in the image, not just ROM DLL exports:
//!
//! * the STMP boot blob (partition type 0x53) — see
//!   [`crate::bootblob`];
//! * every ROM TOC module, including EXE modules (kernel / diag
//!   app), which have 0 exports but whose code is analysed with the
//!   same engine as DLL exports ([`crate::analyze_module`]);
//! * every ROM file (the 51 non-module files): PE files are analysed
//!   as modules, everything else is classified by magic bytes and
//!   hashed — no file is left unlisted;
//! * every NAND FAT PE file, found by ACTUAL PE HEADER (first two
//!   bytes `MZ` read from the file's first cluster), never by file
//!   extension — most FAT `.bin`/`.dat` files are data, not code.
//!
//! Provenance is recorded per binary: origin partition + path + hash.
//! Nothing device-specific is hardcoded: EXE modules are found by the
//! PE characteristics DLL flag, the boot partition by MBR type, NAND
//! PEs by header scan, and the "diagnostic NK" search is a name +
//! header search over the whole FAT inventory whose (negative) result
//! is recorded, not assumed.
//!
//! Ported from `extract/coverage.py`; records are [`Json`] values in
//! exactly the Python dict shapes.

use crate::analyze_module::analyze_module;
use crate::bootblob::{boot_blob_to_dict, parse_boot_partition};
use crate::callsites::export_key;
use crate::detect::{detect_input, imgfs_detected, DEGRADED_KINDS};
use crate::fat::{parse_mbr_partitions, FatEntry, FatVolume};
use crate::imgfs::{
    find_imgfs_header, is_imgfs, parse_msflsh50, walk_imgfs,
    IMGFS_COMPRESSION_XPH, IMGFS_COMPRESSION_XPR,
};
use crate::model::Json;
use crate::pdata::parse_pdata;
use crate::pe::{parse_pe, PEFile};
use crate::romimage::{parse_emmc, Module, RomImage};
use crate::sha256::{sha256_hex, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const NAND_FAT_TYPES: [u8; 5] = [0x0B, 0x0C, 0x0E, 0x06, 0x01];
pub const IMAGE_FILE_DLL: u16 = 0x2000;

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn int(v: u64) -> Json {
    Json::Num(v.to_string())
}

fn hex(v: u64) -> Json {
    Json::Str(format!("{v:#x}"))
}

/// Python `re` search for `(^|[^a-z0-9])(nk|diag)` on a lowercased
/// basename.
fn diag_nk_name_match(base_lower: &str) -> bool {
    let bytes = base_lower.as_bytes();
    for token in [&b"nk"[..], &b"diag"[..]] {
        let mut i = 0;
        while i + token.len() <= bytes.len() {
            if &bytes[i..i + token.len()] == token
                && (i == 0
                    || !(bytes[i - 1].is_ascii_lowercase()
                        || bytes[i - 1].is_ascii_digit()))
            {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn basename(path: &str) -> &str {
    // Python Path(path).name on POSIX: last component.
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => &trimmed[i + 1..],
        None => trimmed,
    }
}

fn suffix_lower(path: &str) -> String {
    // Python Path(path).suffix.lower()
    let name = basename(path);
    match name.rfind('.') {
        Some(i) if i > 0 => name[i..].to_lowercase(),
        _ => String::new(),
    }
}

/// ASCII + UTF-16LE string runs of a PE image (counts + samples).
pub fn extract_pe_strings(data: &[u8], min_len: usize, limit: usize) -> Json {
    let mut ascii_runs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if (0x20..=0x7e).contains(&data[i]) {
            let start = i;
            while i < data.len() && (0x20..=0x7e).contains(&data[i]) {
                i += 1;
            }
            if i - start >= min_len {
                ascii_runs.push(
                    String::from_utf8_lossy(&data[start..i]).into_owned(),
                );
            }
        } else {
            i += 1;
        }
    }
    let mut utf16_runs: Vec<String> = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if (0x20..=0x7e).contains(&data[i]) && data[i + 1] == 0 {
            let mut text = String::new();
            while i + 1 < data.len()
                && (0x20..=0x7e).contains(&data[i])
                && data[i + 1] == 0
            {
                text.push(data[i] as char);
                i += 2;
            }
            if text.len() >= min_len {
                utf16_runs.push(text);
            }
        } else {
            i += 1;
        }
    }
    obj(vec![
        ("ascii_count", int(ascii_runs.len() as u64)),
        ("utf16_count", int(utf16_runs.len() as u64)),
        (
            "ascii_sample",
            Json::Arr(
                ascii_runs
                    .iter()
                    .take(limit)
                    .map(|s| Json::Str(s.clone()))
                    .collect(),
            ),
        ),
        (
            "utf16_sample",
            Json::Arr(
                utf16_runs
                    .iter()
                    .take(limit)
                    .map(|s| Json::Str(s.clone()))
                    .collect(),
            ),
        ),
    ])
}

/// Classify one ROM file entry by magic bytes (never by name).
pub fn classify_rom_file(name: &str, data: &[u8]) -> Json {
    let size = data.len();
    let sha = sha256_hex(data);
    let (mut kind, mut detail) = if data.starts_with(b"MZ") {
        ("pe", "MZ/PE executable (analysed as a module)")
    } else if data.starts_with(b"RIFF") {
        ("wav", "RIFF/WAVE audio")
    } else if data.starts_with(b"BM") {
        ("bmp", "Windows bitmap")
    } else if data.starts_with(&[0xff, 0xd8]) {
        ("jpeg", "JPEG image")
    } else if data.starts_with(&[0x00, 0x01, 0x00, 0x00]) {
        ("ttf", "TrueType font")
    } else if data.starts_with(&[0x0a, 0x00])
        || data.starts_with(&[0x00, 0x00, 0x00, 0x00])
    {
        ("nls", "NLS / binary table data")
    } else if (data.starts_with(b"[") || data.starts_with(b";"))
        && !data[..64.min(data.len())].contains(&0)
    {
        ("ini-text", "ASCII text / .ini-style config")
    } else if data[..256.min(data.len())]
        .iter()
        .all(|b| matches!(b, b'\r' | b'\n' | b'\t' | b' ') || (0x20..0x7f).contains(b))
        && data.len() < 100000
    {
        ("text", "ASCII text")
    } else if data.starts_with(&[0x00, 0x00]) && data.contains(&0) {
        ("binary-data", "binary data (no known code magic)")
    } else {
        ("binary-data", "binary data (no known code magic)")
    };
    // UTF-16 text (e.g. .ini / .dat files stored as UTF-16LE) is
    // recognisable by the alternating-zero pattern, not by extension.
    if kind == "binary-data" && data.len() >= 4 {
        let sample = &data[..512.min(data.len())];
        let zeros = (1..sample.len()).step_by(2).filter(|i| sample[*i] == 0).count();
        if zeros > sample.len() / 4 {
            kind = "utf16-text";
            detail = "UTF-16LE text / config data";
        }
    }
    obj(vec![
        ("name", Json::Str(name.to_string())),
        ("size", int(size as u64)),
        ("sha256", Json::Str(sha)),
        ("kind", Json::str(kind)),
        ("detail", Json::str(detail)),
    ])
}

/// Classify + hash every ROM file entry (all 51 in this image).
pub fn analyze_rom_files(rom: &RomImage) -> Vec<Json> {
    let mut out = Vec::new();
    for f in &rom.files {
        let mut row = classify_rom_file(&f.name, &f.data);
        row.set("origin", Json::str("rom-file"));
        row.set("real_size", int(f.real_size as u64));
        row.set("compressed", Json::Bool(f.compressed));
        if row.get("kind").and_then(|v| v.as_str()) == Some("pe") {
            match parse_pe(&f.data) {
                Ok(pe) => {
                    let mut imports: Vec<String> =
                        pe.imports.iter().map(|i| i.dll.clone()).collect();
                    imports.sort();
                    imports.dedup();
                    row.set(
                        "pe",
                        obj(vec![
                            ("exports", int(pe.export_count() as u64)),
                            (
                                "imports",
                                Json::Arr(
                                    imports
                                        .into_iter()
                                        .map(Json::Str)
                                        .collect(),
                                ),
                            ),
                            ("entry_rva", hex(pe.entry_rva as u64)),
                            ("machine", hex(pe.machine as u64)),
                        ]),
                    );
                }
                Err(exc) => {
                    row.set("pe_error", Json::Str(exc.0));
                }
            }
        }
        out.push(row);
    }
    out
}

/// ROM TOC modules that are EXEs, by PE characteristics.
///
/// A module whose characteristics lack IMAGE_FILE_DLL (0x2000) is
/// an executable, not a DLL — kernel/diag EXEs are found this
/// way, with no name hardcoding.
pub fn find_exe_modules(rom: &RomImage) -> Vec<(&Module, PEFile)> {
    let mut exes = Vec::new();
    for m in &rom.modules {
        let pe = match parse_pe(&m.pe) {
            Ok(pe) => pe,
            Err(_) => continue, // unparseable module: skip
        };
        if pe.characteristics & IMAGE_FILE_DLL == 0 {
            exes.push((m, pe));
        }
    }
    exes
}

/// Group per-function Import rows by DLL (pe.Import is one row
/// per imported function).
fn group_imports(pe: &PEFile) -> Json {
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for imp in &pe.imports {
        let fname = imp
            .name
            .clone()
            .unwrap_or_else(|| format!("Ordinal_{}", imp.ordinal.unwrap_or(0)));
        match grouped.iter_mut().find(|(dll, _)| *dll == imp.dll) {
            Some((_, fns)) => fns.push(fname),
            None => grouped.push((imp.dll.clone(), vec![fname])),
        }
    }
    grouped.sort_by(|a, b| a.0.cmp(&b.0));
    Json::Arr(
        grouped
            .into_iter()
            .map(|(dll, fns)| {
                obj(vec![
                    ("dll", Json::Str(dll)),
                    (
                        "functions",
                        Json::Arr(fns.into_iter().map(Json::Str).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

/// Full code analysis of one EXE (0 exports is normal for EXEs).
///
/// Uses the same engine as DLL inference: entry point + .pdata
/// function starts are disassembled, imports and call sites are
/// recorded.  The result is a function inventory, not signatures —
/// an EXE has no exports to infer signatures for.
pub fn analyze_exe(
    name: &str,
    pe_bytes: &[u8],
    global_va_map: Option<&HashMap<i64, (String, String)>>,
) -> Result<Json, String> {
    let pe = parse_pe(pe_bytes).map_err(|e| e.0)?;
    let mut result = obj(vec![
        ("name", Json::Str(name.to_string())),
        ("sha256", Json::Str(sha256_hex(pe_bytes))),
        ("size", int(pe_bytes.len() as u64)),
        ("exports", int(pe.export_count() as u64)),
        ("entry_rva", hex(pe.entry_rva as u64)),
        ("image_base", hex(pe.image_base as u64)),
        ("machine", hex(pe.machine as u64)),
        ("subsystem", int(pe.subsystem as u64)),
        (
            "sections",
            Json::Arr(
                pe.sections
                    .iter()
                    .map(|s| {
                        obj(vec![
                            ("name", Json::Str(s.name.clone())),
                            ("rva", hex(s.virtual_address as u64)),
                            ("vsize", int(s.virtual_size as u64)),
                            ("raw_size", int(s.raw_size as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("imports", group_imports(&pe)),
        ("strings", extract_pe_strings(pe_bytes, 6, 200)),
    ]);
    let empty_map: HashMap<i64, (String, String)> = HashMap::new();
    match analyze_module(name, pe_bytes, global_va_map.unwrap_or(&empty_map)) {
        Ok(analysis) => {
            let targets: BTreeSet<String> = analysis
                .callsites
                .iter()
                .filter(|c| !c.target_dll.is_empty())
                .map(|c| format!("{}!{}", c.target_dll, c.target_key))
                .collect();
            result.set(
                "analysis",
                obj(vec![
                    ("n_funcs", int(analysis.n_funcs as u64)),
                    ("n_callsites", int(analysis.callsites.len() as u64)),
                    (
                        "callsite_targets",
                        Json::Arr(targets.into_iter().map(Json::Str).collect()),
                    ),
                    (
                        "pdb",
                        analysis
                            .pdb
                            .clone()
                            .map(Json::Str)
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "thunk_map",
                        Json::Obj(
                            analysis
                                .thunk_map
                                .iter()
                                .map(|(k, (dll, key))| {
                                    (
                                        k.to_string(),
                                        Json::Arr(vec![
                                            Json::Str(dll.clone()),
                                            Json::Str(key.clone()),
                                        ]),
                                    )
                                })
                                .collect(),
                        ),
                    ),
                ]),
            );
        }
        Err(exc) => {
            result.set("analysis", obj(vec![("error", Json::Str(exc))]));
        }
    }
    Ok(result)
}

/// First `n` bytes of a FAT file, reading one cluster at most.
fn first_bytes(vol: &mut FatVolume, entry: &FatEntry, n: usize) -> Vec<u8> {
    if entry.size == 0 || entry.first_cluster < 2 {
        return Vec::new();
    }
    match vol.read_cluster(entry.first_cluster) {
        Ok(cluster) => cluster[..n.min(cluster.len())].to_vec(),
        Err(_) => Vec::new(), // unreadable cluster: not a PE
    }
}

/// Scan EVERY FAT file for a real MZ/PE header (not by extension).
///
/// Walks all FAT partitions, reads each file's first cluster, and
/// only reads + parses the full file when the header is `MZ`.
/// Returns the PE files found (with provenance) plus scan totals —
/// including how many `.exe`/`.bin` files turned out NOT to be
/// PEs, which is the point of scanning by header.
///
/// Degraded-coverage mode (round 7): an input with no MBR — a
/// B000FF `.bin`, a flat XIP ROM, an IMGFS image — has no FAT
/// partitions to walk, so the scan returns an `absent` record
/// (`status: "absent"`, same count keys, all zero) instead of
/// raising.  The absence is the finding, and the caller records it
/// as not-examined.  An *unrecognised* input (no container magic
/// at all) still errors: degrading there would hide a
/// corrupt/unsupported file behind an empty result.
pub fn scan_fat_pes(image_path: &str) -> Result<Json, String> {
    let parts = match parse_mbr_partitions(image_path) {
        Ok(parts) => parts,
        Err(exc) => {
            let det = detect_input(image_path)?;
            let kind = det
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !DEGRADED_KINDS.contains(&kind.as_str()) {
                return Err(exc);
            }
            return Ok(obj(vec![
                ("status", Json::str("absent")),
                (
                    "reason",
                    Json::Str(format!(
                        "no MBR partition table in this input \
                         (detected kind: {kind}); no FAT volumes \
                         could be enumerated, so no NAND PE files \
                         were examined"
                    )),
                ),
                ("files_scanned", int(0)),
                ("pe_files", Json::Arr(Vec::new())),
                ("pe_count", int(0)),
                ("ext_pe_like_files", int(0)),
                ("ext_pe_like_but_not_pe", int(0)),
            ]));
        }
    };
    let mut pe_files: Vec<Json> = Vec::new();
    let mut scanned = 0u64;
    let mut ext_pe_like = 0u64;
    let mut ext_not_pe = 0u64;
    for part in &parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        let mut vol = match FatVolume::open(
            image_path,
            part.offset_bytes(),
            part.index as i64,
        ) {
            Ok(vol) => vol,
            Err(_) => continue, // unreadable partition
        };
        let entries = match vol.walk() {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in &entries {
            if entry.is_dir {
                continue;
            }
            scanned += 1;
            let suffix = suffix_lower(&entry.path);
            let is_ext_pe_like = matches!(
                suffix.as_str(),
                ".exe" | ".dll" | ".cpl" | ".ocx" | ".bin"
            );
            if is_ext_pe_like {
                ext_pe_like += 1;
            }
            let head = first_bytes(&mut vol, entry, 2);
            if head != b"MZ" {
                if is_ext_pe_like {
                    ext_not_pe += 1;
                }
                continue;
            }
            let data = match vol.read_file(entry) {
                Ok(data) => data,
                Err(exc) => {
                    pe_files.push(obj(vec![
                        ("path", Json::Str(entry.path.clone())),
                        ("size", int(entry.size as u64)),
                        ("sha256", Json::Null),
                        ("origin", Json::str("nand-fat")),
                        ("partition", int(part.index as u64)),
                        ("error", Json::Str(exc)),
                    ]));
                    continue;
                }
            };
            let mut row = obj(vec![
                ("path", Json::Str(entry.path.clone())),
                ("size", int(entry.size as u64)),
                ("sha256", Json::Str(sha256_hex(&data))),
                ("origin", Json::str("nand-fat")),
                ("partition", int(part.index as u64)),
            ]);
            match parse_pe(&data) {
                Ok(pe) => {
                    let mut imports: Vec<String> =
                        pe.imports.iter().map(|i| i.dll.clone()).collect();
                    imports.sort();
                    imports.dedup();
                    // Function inventory from .pdata (cheap: no full
                    // own-code scan) + strings, for every NAND PE.
                    // Adjudicated difference: the Python original
                    // computed len(_pdata_functions(pe, data)) where
                    // the result type has no __len__, so the
                    // TypeError was swallowed and the field was
                    // always None (30/30 on the reference image).
                    // The intended count is recorded here instead.
                    let pdata_functions =
                        int(parse_pdata(&pe, &data).starts().len() as u64);
                    row.set(
                        "pe",
                        obj(vec![
                            ("exports", int(pe.export_count() as u64)),
                            ("named_exports", int(pe.named_count() as u64)),
                            (
                                "ordinal_only",
                                int(pe.ordinal_only_count() as u64),
                            ),
                            ("forwarders", int(pe.forwarder_count() as u64)),
                            (
                                "imports",
                                Json::Arr(
                                    imports.into_iter().map(Json::Str).collect(),
                                ),
                            ),
                            ("entry_rva", hex(pe.entry_rva as u64)),
                            ("machine", hex(pe.machine as u64)),
                            (
                                "is_dll",
                                Json::Bool(
                                    pe.characteristics & IMAGE_FILE_DLL != 0,
                                ),
                            ),
                            ("pdata_functions", pdata_functions),
                        ]),
                    );
                    row.set("strings", extract_pe_strings(&data, 6, 200));
                }
                Err(exc) => {
                    row.set("pe_error", Json::Str(exc.0));
                }
            }
            pe_files.push(row);
        }
    }
    let pe_count = pe_files.len() as u64;
    Ok(obj(vec![
        ("files_scanned", int(scanned)),
        ("pe_files", Json::Arr(pe_files)),
        ("pe_count", int(pe_count)),
        ("ext_pe_like_files", int(ext_pe_like)),
        ("ext_pe_like_but_not_pe", int(ext_not_pe)),
    ]))
}

/// Look for a diagnostic NK image; record the (negative) result.
///
/// Searches (a) FAT file names for `nk` / `diag` tokens and
/// (b) the header scan (scan_fat_pes) for any NK/diag-named PE.
/// The conclusion is derived from the hits actually found, never
/// from an assumed kernel/diag module name.  The search and its
/// evidence are recorded so the question is closed with data,
/// not assumed away.
///
/// Degraded-coverage mode (round 7): when the input has no FAT
/// partitions (`fat_available=false` — a B000FF / flat-XIP /
/// IMGFS input), there is no FAT inventory to search, so the
/// result is `status: "not-examined"` and the conclusion says
/// so, instead of claiming the FAT inventory was searched.  The
/// ROM modules are still covered by the ROM inventory itself.
pub fn search_diag_nk(
    inventory_rows: Option<&[Json]>,
    fat_available: bool,
) -> Json {
    if !fat_available {
        return obj(vec![
            (
                "searched",
                Json::str(
                    "none — no FAT partitions in this input (no MBR \
                     partition table), so no FAT inventory exists to \
                     search",
                ),
            ),
            ("name_hits", Json::Arr(Vec::new())),
            ("diagnostic_nk_found", Json::Bool(false)),
            ("status", Json::str("not-examined")),
            (
                "conclusion",
                Json::str(
                    "Cannot be determined from this input: there are \
                     no FAT partitions to search. Kernel/diag modules \
                     listed in the ROM TOC are still covered as ROM \
                     modules — see rom_modules / exe_modules in this \
                     inventory.",
                ),
            ),
        ]);
    }
    let mut name_hits: Vec<Json> = Vec::new();
    if let Some(rows) = inventory_rows {
        for row in rows {
            let path = row.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let base = basename(path).to_lowercase();
            if diag_nk_name_match(&base) {
                name_hits.push(obj(vec![
                    (
                        "path",
                        row.get("path").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "size",
                        row.get("size").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "partition",
                        row.get("partition").cloned().unwrap_or(Json::Null),
                    ),
                ]));
            }
        }
    }
    let conclusion = if name_hits.is_empty() {
        "No separate diagnostic NK binary was found in the FAT \
         inventory: it contains no nk/diag-named file (the header \
         scan result is recorded separately by the caller)."
            .to_string()
    } else {
        format!(
            "The FAT inventory contains {} nk/diag-named file(s) \
             (see name_hits); whether any is a diagnostic NK \
             binary is decided by the header scan recorded \
             separately by the caller.",
            name_hits.len()
        )
    };
    obj(vec![
        (
            "searched",
            Json::str(
                "fat inventory names (nk/diag tokens) + header scan \
                 of all FAT files",
            ),
        ),
        ("name_hits", Json::Arr(name_hits)),
        ("diagnostic_nk_found", Json::Bool(false)),
        ("conclusion", Json::Str(conclusion)),
    ])
}

/// Walk the IMGFS region of `image_path` (round 9 wiring).
///
/// This is the coverage stage's IMGFS inventory: it locates the
/// region (an MBR type-`0x25` partition first; otherwise a scan
/// for the IMGFS UUID in the first 64 MiB — the same bound the
/// flat-XIP detector uses), parses the `MSFLSH50` sector when
/// one is present at file offset 0x200, and walks the directory
/// with [`walk_imgfs`] (metadata only — no data is decompressed
/// here, so the walk stays cheap; per-area *availability* is
/// still reported: raw and XPR areas are decodable, XPH/LZX areas
/// are listed but their data is not).
///
/// The record is always `coverage_mode: "partial"` with its
/// own `not_examined` list: the walker is verified on
/// synthetic fixtures only (no real WM6+ image exists in this
/// sandbox), registry hives are listed but not parsed, module
/// PE reconstruction is not implemented, and a region larger
/// than `region_cap_bytes` is walked only up to the cap (the
/// cap and the truncation are recorded, never hidden).  A
/// region that cannot be walked at all returns
/// `status: "error"` (bad UUID / bad header / truncated
/// directory) or `"not-found"` (no 0x25 partition and no UUID
/// in the scanned window) — never an error, so one bad
/// IMGFS region cannot hide the rest of the inventory.
pub fn scan_imgfs(image_path: &str, region_cap_bytes: u64) -> Json {
    let size = std::fs::metadata(image_path).map(|m| m.len()).unwrap_or(0);
    let head: Vec<u8> = {
        let mut buf = vec![0u8; 0x240];
        match std::fs::File::open(image_path) {
            Ok(mut f) => {
                let n = f.read(&mut buf).unwrap_or(0);
                buf.truncate(n);
                buf
            }
            Err(_) => Vec::new(),
        }
    };
    let mut record = obj(vec![
        ("coverage_mode", Json::str("partial")),
        ("region_cap_bytes", int(region_cap_bytes)),
        ("not_examined", Json::Arr(Vec::new())),
    ]);

    // Locate the region: MBR type-0x25 partition, else UUID scan.
    let mut region_offset: Option<u64> = None;
    let mut region_size: Option<u64> = None;
    let mut located_by: Option<&str> = None;
    let parts = parse_mbr_partitions(image_path).unwrap_or_default();
    for part in &parts {
        if part.type_code == 0x25 {
            region_offset = Some(part.offset_bytes());
            region_size = Some(part.size_bytes());
            located_by = Some("mbr-partition-0x25");
            break;
        }
    }
    if region_offset.is_none() {
        let window_len = size.min(64 << 20) as usize;
        let mut window = vec![0u8; window_len];
        if let Ok(mut f) = std::fs::File::open(image_path) {
            let n = f.read(&mut window).unwrap_or(0);
            window.truncate(n);
        }
        if let Some(found) = find_imgfs_header(&window) {
            region_offset = Some(found as u64);
            region_size = Some(size - found as u64);
            located_by = Some("uuid-scan-first-64MiB");
        }
    }
    let (region_offset, region_size) = match (region_offset, region_size) {
        (Some(o), Some(s)) => (o, s),
        _ => {
            record.set("status", Json::str("not-found"));
            record.set("located_by", Json::Null);
            record.set("region_offset", Json::Null);
            record.set("region_size", Json::Null);
            record.set(
                "reason",
                Json::str(
                    "IMGFS was detected (MSFLSH50 header and/or MBR \
                     type-0x25 partition) but no IMGFS region could \
                     be located: no type-0x25 partition and no IMGFS \
                     UUID in the first 64 MiB",
                ),
            );
            record.set(
                "not_examined",
                Json::Arr(vec![obj(vec![
                    ("category", Json::str("imgfs")),
                    (
                        "reason",
                        Json::str(
                            "no IMGFS region could be located, so no \
                             IMGFS files, modules or registry hives \
                             were examined",
                        ),
                    ),
                ])]),
            );
            return record;
        }
    };
    record.set(
        "located_by",
        located_by.map(Json::str).unwrap_or(Json::Null),
    );
    record.set("region_offset", int(region_offset));
    record.set("region_size", int(region_size));

    // MSFLSH50 sector at file offset 0x200, when present.
    if is_imgfs(&head) {
        let sector: Vec<u8> = {
            let mut buf = vec![0u8; 4096];
            match std::fs::File::open(image_path) {
                Ok(mut f) => {
                    let _ = f.seek(SeekFrom::Start(0x200));
                    let n = f.read(&mut buf).unwrap_or(0);
                    buf.truncate(n);
                    buf
                }
                Err(_) => Vec::new(),
            }
        };
        match parse_msflsh50(&sector) {
            Ok(parsed) => {
                record.set("msflsh50", parsed);
                record.set("msflsh50_error", Json::Null);
            }
            Err(exc) => {
                record.set("msflsh50", Json::Null);
                record.set("msflsh50_error", Json::Str(exc));
            }
        }
    }

    // Read the region (capped) and walk it.
    let to_read = region_size;
    let read_len = to_read.min(region_cap_bytes);
    record.set("region_bytes_read", int(read_len));
    record.set(
        "region_truncated",
        Json::Bool(to_read > region_cap_bytes),
    );
    let region: Vec<u8> = {
        let mut buf = vec![0u8; read_len as usize];
        match std::fs::File::open(image_path) {
            Ok(mut f) => {
                let _ = f.seek(SeekFrom::Start(region_offset));
                let mut read = 0usize;
                while read < buf.len() {
                    match f.read(&mut buf[read..]) {
                        Ok(0) => break,
                        Ok(n) => read += n,
                        Err(_) => break,
                    }
                }
                buf.truncate(read);
                buf
            }
            Err(_) => Vec::new(),
        }
    };
    let walked = match walk_imgfs(&region, false) {
        Ok(walked) => walked,
        Err(exc) => {
            record.set("status", Json::str("error"));
            record.set("error", Json::Str(exc.clone()));
            record.set("header", Json::Null);
            record.set("files", Json::Arr(Vec::new()));
            record.set("file_count", int(0));
            record.set("module_count", int(0));
            record.set(
                "not_examined",
                Json::Arr(vec![obj(vec![
                    ("category", Json::str("imgfs")),
                    (
                        "reason",
                        Json::Str(format!(
                            "IMGFS region found at file offset \
                             {region_offset:#x} but the directory walk \
                             failed ({exc}); no IMGFS files, modules or \
                             registry hives were examined"
                        )),
                    ),
                ])]),
            );
            return record;
        }
    };
    let header = &walked.header;
    record.set("header", header.to_json());

    // (availability label, decodable?) for one index area.
    let area_availability = |compsize: u32, fullsize: u32| -> (String, bool) {
        if compsize == fullsize {
            ("raw".to_string(), true)
        } else if compsize > fullsize {
            ("error:compsize-greater-than-fullsize".to_string(), false)
        } else if header.compressiontype == IMGFS_COMPRESSION_XPR {
            ("xpr".to_string(), true)
        } else if header.compressiontype == IMGFS_COMPRESSION_XPH {
            ("unavailable:xph".to_string(), false)
        } else {
            (
                format!("unavailable:{}", header.compression.to_lowercase()),
                false,
            )
        }
    };

    let mut files: Vec<Json> = Vec::new();
    let mut n_modules = 0u64;
    let mut n_sections = 0u64;
    let mut n_areas = 0u64;
    let mut total_entry_bytes = 0u64;
    let mut data_avail = 0u64;
    let mut data_unavail = 0u64;
    let mut unavailable_names: Vec<String> = Vec::new();
    for f in &walked.files {
        total_entry_bytes += f.size as u64;
        if f.is_module {
            n_modules += 1;
        }
        n_sections += f.sections.len() as u64;
        let mut entry_unavail = false;
        let mut areas: Vec<Json> = Vec::new();
        for a in &f.areas {
            let (label, ok) = area_availability(a.compsize, a.fullsize);
            areas.push(obj(vec![
                ("compsize", int(a.compsize as u64)),
                ("fullsize", int(a.fullsize as u64)),
                ("ptr", int(a.ptr as u64)),
                ("data", Json::Str(label)),
            ]));
            n_areas += 1;
            if ok {
                data_avail += a.fullsize as u64;
            } else {
                data_unavail += a.fullsize as u64;
                entry_unavail = true;
            }
        }
        let mut sections: Vec<Json> = Vec::new();
        for s in &f.sections {
            let mut sec_areas: Vec<Json> = Vec::new();
            for a in &s.areas {
                let (label, ok) = area_availability(a.compsize, a.fullsize);
                sec_areas.push(obj(vec![
                    ("compsize", int(a.compsize as u64)),
                    ("fullsize", int(a.fullsize as u64)),
                    ("ptr", int(a.ptr as u64)),
                    ("data", Json::Str(label)),
                ]));
                n_areas += 1;
                if ok {
                    data_avail += a.fullsize as u64;
                } else {
                    data_unavail += a.fullsize as u64;
                    entry_unavail = true;
                }
            }
            sections.push(obj(vec![
                ("name", Json::Str(s.name.clone())),
                ("size", int(s.size as u64)),
                ("areas", Json::Arr(sec_areas)),
            ]));
        }
        if entry_unavail {
            unavailable_names.push(f.name.clone());
        }
        files.push(obj(vec![
            ("name", Json::Str(f.name.clone())),
            ("is_module", Json::Bool(f.is_module)),
            ("size", int(f.size as u64)),
            ("offset", int(f.offset as u64)),
            ("attr", int(f.attr as u64)),
            ("filetime", int(f.filetime)),
            ("areas", Json::Arr(areas)),
            ("sections", Json::Arr(sections)),
            ("data_available", Json::Bool(!entry_unavail)),
            (
                "data_unavailable_reason",
                if entry_unavail
                    && (header.compression == "XPH"
                        || header.compression == "LZX")
                {
                    Json::Str(format!(
                        "XPH/LZX-compressed data is listed but not \
                         decoded (compression {})",
                        header.compression
                    ))
                } else {
                    Json::Null
                },
            ),
        ]));
    }
    let file_count = files.len() as u64;
    let mut unavailable_sorted: Vec<String> = unavailable_names.clone();
    unavailable_sorted.sort();
    unavailable_sorted.dedup();
    record.set("status", Json::str("partial"));
    record.set("files", Json::Arr(files));
    record.set("file_count", int(file_count));
    record.set("module_count", int(n_modules));
    record.set("section_count", int(n_sections));
    record.set("area_count", int(n_areas));
    record.set("total_entry_bytes", int(total_entry_bytes));
    record.set("data_bytes_available", int(data_avail));
    record.set("data_bytes_unavailable", int(data_unavail));
    record.set(
        "files_with_unavailable_data",
        Json::Arr(unavailable_sorted.into_iter().map(Json::Str).collect()),
    );
    record.set(
        "warnings",
        Json::Arr(
            walked
                .warnings
                .iter()
                .map(|w| Json::Str(w.clone()))
                .collect(),
        ),
    );
    let mut not_examined = vec![obj(vec![
        ("category", Json::str("imgfs-registry")),
        (
            "reason",
            Json::str(
                "IMGFS files are listed; .hv registry hives are not \
                 parsed (a separate step)",
            ),
        ),
    ])];
    if !unavailable_names.is_empty() {
        not_examined.push(obj(vec![
            ("category", Json::str("imgfs-data")),
            (
                "reason",
                Json::Str(format!(
                    "{} file(s) have {}-compressed data that is listed \
                     but not decoded (XPR/XPRESS-Huffman only)",
                    unavailable_names.len(),
                    header.compression
                )),
            ),
        ]));
    }
    if n_modules > 0 {
        not_examined.push(obj(vec![
            ("category", Json::str("imgfs-modules")),
            (
                "reason",
                Json::Str(format!(
                    "{n_modules} module(s) listed; PE reconstruction \
                     from file + section data is not implemented (the \
                     walker exposes both)"
                )),
            ),
        ]));
    }
    if to_read > region_cap_bytes {
        not_examined.push(obj(vec![
            ("category", Json::str("imgfs-region")),
            (
                "reason",
                Json::Str(format!(
                    "IMGFS region is {to_read} bytes but only \
                     {read_len} bytes (cap {region_cap_bytes}) were \
                     read; files beyond the cap were not examined"
                )),
            ),
        ]));
    }
    not_examined.push(obj(vec![
        ("category", Json::str("imgfs-verification")),
        (
            "reason",
            Json::str(
                "walker verified on synthetic fixtures only — no real \
                 WM6+ image exists in this sandbox to verify against",
            ),
        ),
    ]));
    record.set("not_examined", Json::Arr(not_examined));
    record
}

/// Build the exhaustive inventory for one image (streamed).
///
/// Heavy work is chunked per binary; nothing holds all file bytes
/// at once (the FAT scan reads one cluster, then one PE, at a time).
pub fn build_exhaustive_inventory(
    image_path: &str,
    fat_inventory_path: Option<&str>,
    progress: &mut dyn FnMut(&str),
) -> Result<Json, String> {
    // Parse first: a non-ROM image must fail here, not after a
    // whole-image hash of a multi-GB dump.  (The hash below still
    // runs for valid images and is recorded unchanged.)
    progress("parsing ROM image");
    let rom = parse_emmc(image_path, None)?;

    if let Some(p) = fat_inventory_path {
        if !Path::new(p).exists() {
            return Err(format!(
                "fat inventory file {p} does not exist — pass the FAT \
                 inventory JSON from a previous extract stage, or omit it"
            ));
        }
    }

    let (image_sha, image_size) = {
        let mut f =
            std::fs::File::open(image_path).map_err(|e| e.to_string())?;
        let mut h = Sha256::new();
        let mut size = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            size += n as u64;
        }
        (h.hexdigest(), size)
    };

    progress("parsing boot blob");
    let (boot, boot_error) = match parse_boot_partition(image_path) {
        Ok(blob) => (Some(boot_blob_to_dict(&blob)), None),
        Err(exc) => (None, Some(exc)),
    };

    progress("classifying ROM files");
    let rom_files = analyze_rom_files(&rom);

    progress("analysing EXE modules");
    // Global VA map (same construction as run_inference): export
    // RVAs + image bases, so direct BLs from an EXE into a ROM DLL
    // resolve to (dll, export) call sites instead of bare addresses.
    let mut global_va_map: HashMap<i64, (String, String)> = HashMap::new();
    for m in &rom.modules {
        let pe0 = match parse_pe(&m.pe) {
            Ok(pe) => pe,
            Err(_) => continue,
        };
        for e in &pe0.exports {
            if e.forwarder.is_none() {
                let va = (pe0.image_base.wrapping_add(e.rva & !1)) as i64;
                global_va_map
                    .insert(va, (m.name.to_lowercase(), export_key(e)));
            }
        }
    }
    let mut exes: Vec<Json> = Vec::new();
    for (m, _pe) in find_exe_modules(&rom) {
        progress(&format!("  exe: {}", m.name));
        let mut row = analyze_exe(
            &m.name,
            &m.pe,
            if global_va_map.is_empty() {
                None
            } else {
                Some(&global_va_map)
            },
        )?;
        row.set("origin", Json::str("rom-toc"));
        row.set("path", Json::Str(format!("\\Windows\\{}", m.name)));
        exes.push(row);
    }

    progress("scanning FAT by PE header");
    let fat = scan_fat_pes(image_path)?;

    let inventory_rows: Option<Vec<Json>> = match fat_inventory_path {
        Some(p) => {
            let text =
                std::fs::read_to_string(p).map_err(|e| e.to_string())?;
            match Json::parse(&text)? {
                Json::Arr(rows) => Some(rows),
                _ => None,
            }
        }
        None => None,
    };
    let fat_available =
        fat.get("status").and_then(|v| v.as_str()) != Some("absent");
    let mut diag_nk =
        search_diag_nk(inventory_rows.as_deref(), fat_available);
    // Cross-check the header scan against the name search: any
    // NK/diag-named PE among the header-scan hits?
    let pe_files: Vec<Json> = fat
        .get("pe_files")
        .and_then(|v| v.as_arr())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let header_scan_names: BTreeSet<String> = pe_files
        .iter()
        .filter_map(|r| r.get("path").and_then(|v| v.as_str()))
        .map(|p| basename(p).to_lowercase())
        .filter(|base| diag_nk_name_match(base))
        .collect();
    diag_nk.set(
        "header_scan_pe_names",
        Json::Arr(
            header_scan_names
                .iter()
                .map(|s| Json::Str(s.clone()))
                .collect(),
        ),
    );
    if !header_scan_names.is_empty() {
        diag_nk.set("diagnostic_nk_found", Json::Bool(true));
        diag_nk.set(
            "conclusion",
            Json::Str(format!(
                "Header scan found NK/diag-named PE file(s): {}",
                header_scan_names
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        );
    }

    let mut rom_modules: Vec<Json> = Vec::new();
    for m in &rom.modules {
        let exports = match parse_pe(&m.pe) {
            Ok(pe) => int(pe.export_count() as u64),
            Err(_) => Json::Null,
        };
        rom_modules.push(obj(vec![
            ("name", Json::Str(m.name.clone())),
            ("origin", Json::str(m.origin)),
            ("path", Json::Str(format!("\\Windows\\{}", m.name))),
            ("size", int(m.pe.len() as u64)),
            ("sha256", Json::Str(sha256_hex(&m.pe))),
            ("exports", exports),
            (
                "analysis",
                Json::str(
                    "infer stage (own-code + callsites per export); EXE \
                     modules get full function analysis here",
                ),
            ),
        ]));
    }

    let total_binaries = (if boot.is_some() { 1 } else { 0 })
        + rom_modules.len()
        + rom_files.len()
        + pe_files.len();

    // Degraded-coverage mode (round 7): when an evidence category
    // could not be examined at all, say so on the inventory itself.
    // The keys below are added ONLY in that case — a full-coverage
    // (v1 eMMC) inventory is byte-identical to before.  "Examined"
    // includes negative results that ran to a conclusion (e.g. an
    // MBR image with no type-0x53 partition: the boot blob was
    // looked for and is absent — see boot_blob_error); "not
    // examined" is only for categories whose examination was
    // impossible (no MBR to locate anything in) or partial (an
    // IMGFS filesystem this tool could only partly walk — the
    // 'imgfs' record says what was and was not examined there).
    let mut not_examined: Vec<Json> = Vec::new();
    let mut examined: Vec<&str> = vec!["rom-modules", "rom-files", "exe-modules"];
    let mut imgfs_record: Option<Json> = None;
    if imgfs_detected(image_path).unwrap_or(false) {
        // Round 9: the IMGFS walker IS wired into this stage now
        // (scan_imgfs above) — the inventory lists the region's
        // files and modules.  The category stays in not_examined
        // for what the walk could NOT examine (registry hives,
        // XPH/LZX data, module PE reconstruction, anything beyond
        // the read cap, and verification against a real image) —
        // the scan record itself carries those as its own
        // not_examined list, with counts.
        let record = scan_imgfs(image_path, 64 << 20);
        let status = record
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let imgfs_reason = if status == "partial" {
            format!(
                "IMGFS region walked by the coverage stage (see the \
                 'imgfs' record: {} files, {} modules listed); \
                 registry hives, XPH/LZX data, module PE \
                 reconstruction and anything beyond the read cap \
                 were not examined",
                record
                    .get("file_count")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0),
                record
                    .get("module_count")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0),
            )
        } else {
            record
                .get("reason")
                .and_then(|v| v.as_str())
                .or_else(|| record.get("error").and_then(|v| v.as_str()))
                .unwrap_or("IMGFS walk failed")
                .to_string()
        };
        not_examined.push(obj(vec![
            ("category", Json::str("imgfs")),
            ("reason", Json::Str(imgfs_reason)),
        ]));
        imgfs_record = Some(record);
    }
    if !fat_available {
        not_examined.push(obj(vec![
            ("category", Json::str("fat-partitions")),
            (
                "reason",
                Json::Str(
                    fat.get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or(
                            "no MBR partition table in this input; no \
                             FAT volumes could be enumerated",
                        )
                        .to_string(),
                ),
            ),
        ]));
        not_examined.push(obj(vec![
            ("category", Json::str("boot-blob")),
            (
                "reason",
                Json::str(
                    "no MBR partition table in this input, so no \
                     type-0x53 STMP boot partition could be located",
                ),
            ),
        ]));
    } else {
        examined.push("fat-scan");
        examined.push("diag-nk-search");
    }
    if boot.is_some() || fat_available {
        examined.push("boot-blob");
    }
    let rom_file_pe_count = rom_files
        .iter()
        .filter(|r| r.get("kind").and_then(|v| v.as_str()) == Some("pe"))
        .count();
    let mut result = obj(vec![
        (
            "image",
            obj(vec![
                ("path", Json::Str(image_path.to_string())),
                ("sha256", Json::Str(image_sha)),
                ("size", int(image_size)),
                ("model", Json::Str(rom.model.clone())),
                ("cpu_type", hex(rom.header.cpu_type as u64)),
                ("load_base", hex(rom.load_base)),
            ]),
        ),
        ("boot_blob", boot.clone().unwrap_or(Json::Null)),
        (
            "boot_blob_error",
            boot_error.map(Json::Str).unwrap_or(Json::Null),
        ),
        ("rom_module_count", int(rom_modules.len() as u64)),
        ("rom_modules", Json::Arr(rom_modules.clone())),
        ("rom_file_count", int(rom_files.len() as u64)),
        ("rom_files", Json::Arr(rom_files.clone())),
        ("rom_file_pe_count", int(rom_file_pe_count as u64)),
        ("exe_module_count", int(exes.len() as u64)),
        ("exe_modules", Json::Arr(exes)),
        ("fat_scan", fat),
        ("nand_pe_count", int(pe_files.len() as u64)),
        ("diag_nk_search", diag_nk),
        ("total_binaries", int(total_binaries as u64)),
        (
            "counts",
            obj(vec![
                ("boot_blob", int(if boot.is_some() { 1 } else { 0 })),
                ("rom_modules", int(rom_modules.len() as u64)),
                ("rom_files", int(rom_files.len() as u64)),
                ("nand_pe_files", int(pe_files.len() as u64)),
                ("total", int(total_binaries as u64)),
            ]),
        ),
    ]);
    if !not_examined.is_empty() {
        // PARTIAL coverage: the counts above cover only what was
        // examined.  Never present them as the whole image.
        result.set("coverage_mode", Json::str("partial"));
        result.set(
            "examined",
            Json::Arr(examined.into_iter().map(Json::str).collect()),
        );
        result.set("not_examined", Json::Arr(not_examined));
    }
    if let Some(record) = imgfs_record {
        // Round 9: the IMGFS inventory (files/modules listed by
        // scan_imgfs).  Added only when an IMGFS region was
        // detected, so a full-coverage inventory is unchanged.
        result.set("imgfs", record);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diag_nk_name_tokens() {
        assert!(diag_nk_name_match("nk.exe"));
        assert!(diag_nk_name_match("diagapp.exe"));
        assert!(diag_nk_name_match("x-nk.bin"));
        assert!(!diag_nk_name_match("link.exe"));
        assert!(!diag_nk_name_match("bank.dat"));
    }

    #[test]
    fn classify_by_magic() {
        let row = classify_rom_file("a.dat", b"MZ....");
        assert_eq!(row.get("kind").and_then(|v| v.as_str()), Some("pe"));
        let row = classify_rom_file("a.txt", b"hello\n");
        assert_eq!(row.get("kind").and_then(|v| v.as_str()), Some("text"));
    }
}
