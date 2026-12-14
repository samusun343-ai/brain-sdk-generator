//! Input-kind detection and raw-NAND geometry probing: Rust port
//! of `formats/detect.py` and `formats/nand.py` (plus the
//! `imgfs_status` record from `formats/imgfs.py`).

use crate::b000ff::B000FF_MAGIC;
use crate::model::Json;
use crate::romimage::{find_ecec, find_romhdr_structural, parse_mbr};
use std::io::{Read, Seek, SeekFrom, Write};

pub const ECEC_SCAN_LIMIT: u64 = 64 << 20;
pub const INPUT_KINDS: [&str; 7] = [
    "emmc-mbr",
    "b000ff",
    "flat-xip",
    "imgfs",
    "mbr-no-os",
    "nand-probable",
    "unknown",
];
pub const DEGRADED_KINDS: [&str; 3] = ["b000ff", "flat-xip", "imgfs"];

pub const MSFLSH50_MAGIC: &[u8] = b"MSFLSH50";
pub const MSFLSH50_OFFSET: usize = 512;
pub const IMGFS_PARTITION_TYPE: u8 = 0x25;

pub fn is_imgfs(data: &[u8]) -> bool {
    data.len() >= MSFLSH50_OFFSET + MSFLSH50_MAGIC.len()
        && &data[MSFLSH50_OFFSET..MSFLSH50_OFFSET + MSFLSH50_MAGIC.len()]
            == MSFLSH50_MAGIC
}

fn not_examined(category: &str, reason: &str) -> Json {
    Json::Obj(vec![
        ("category".into(), Json::str(category)),
        ("reason".into(), Json::str(reason)),
    ])
}

fn fat_not_examined() -> Json {
    not_examined(
        "fat-partitions",
        "no MBR partition table in this input, so no FAT volumes could be enumerated; NAND PE files, \\BOOK content data and the FAT inventory were not examined",
    )
}

fn boot_not_examined() -> Json {
    not_examined(
        "boot-blob",
        "no MBR partition table in this input, so no type-0x53 STMP boot partition could be located",
    )
}

fn imgfs_not_examined() -> Json {
    not_examined(
        "imgfs",
        "MSFLSH50 header / type-0x25 IMGFS partition found; detection only locates the region — the coverage stage walks it (scan_imgfs: files/modules listed in the 'imgfs' record of coverage.json, XPR data decodable, XPH/LZX data and registry hives not examined; walker verified on synthetic fixtures only)",
    )
}

pub fn imgfs_status() -> Json {
    let arr = |items: &[&str]| {
        Json::Arr(items.iter().map(|s| Json::str(s)).collect())
    };
    Json::Obj(vec![
        ("status".into(), Json::str("partial")),
        (
            "detected_by".into(),
            Json::str("MSFLSH50 header and/or an MBR partition of type 0x25; IMGFS UUID at the region start"),
        ),
        (
            "reason".into(),
            Json::str("IMGFS directory walker implemented with XPR (XPRESS Huffman) decompression, verified on synthetic fixtures only; XPH/LZX data is not decoded, and the walker is wired into the coverage stage (scan_imgfs: the 'imgfs' record of coverage.json lists the region's files)"),
        ),
        (
            "implemented".into(),
            arr(&[
                "MSFLSH50 FlashLayoutSector parser (reserved + region entries)",
                "IMGFS header parser (direntsize 0x34, chunk/block geometry, compression type)",
                "directory walker: dir-block chain (magic 0x2f5314ce), file/module/section/name entries, index blocks",
                "XPR (XPRESS Huffman) decompression via the tool's [MS-XCA] decoder, verified against wimlib vectors",
                "coverage wiring (round 9): scan_imgfs locates the region and lists its files/modules in coverage.json",
            ]),
        ),
        (
            "not_examined".into(),
            arr(&["imgfs registry hives (files are listed; .hv parsing is a separate step)"]),
        ),
        (
            "limitations".into(),
            arr(&[
                "walker verified on synthetic fixtures only — no real WM6+ image exists in this sandbox to verify against",
                "XPH and LZX compression types are listed but their data is not decoded (XPH framing unverified, LZX is a different algorithm)",
                "coverage wiring reads only the first 64 MiB of a region by default (the cap and any truncation are recorded in the scan record); a larger region is walked only up to the cap",
                "raw-NAND FTL remapping is out of scope: linearise a NAND dump with strip-nand first (best-effort)",
                "module PE reconstruction from file + section data is not implemented (the walker exposes both)",
            ]),
        ),
        (
            "what_would_be_needed".into(),
            arr(&[
                "a real WM6+ image (.nb0/.nb) to develop and verify against — none exists in this sandbox",
                "XPH framing verified against a real XPH image or its decompressor, and an LZX decoder",
            ]),
        ),
        (
            "what_was_done_instead".into(),
            Json::str("the small classic XIP up front (kernel) is parsed by the existing flat-XIP parser when it carries an ECEC marker; the IMGFS region behind it is walked by walk_imgfs, with XPR data decompressed"),
        ),
    ])
}

pub fn imgfs_detected(path: &str) -> Result<bool, String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut head = vec![0u8; MSFLSH50_OFFSET + 64];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    if is_imgfs(&head) {
        return Ok(true);
    }
    if head.len() >= 512 && &head[510..512] == b"\x55\xaa" {
        let parts = match parse_mbr(&head) {
            Ok(p) => p,
            Err(_) => return Ok(false),
        };
        return Ok(parts.iter().any(|p| p.ptype == IMGFS_PARTITION_TYPE));
    }
    Ok(false)
}

fn scan_ecec(path: &str, size: u64) -> Result<bool, String> {
    let limit = size.min(ECEC_SCAN_LIMIT);
    let chunk = 1u64 << 20;
    let overlap = 16usize;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut pos = 0u64;
    let mut tail: Vec<u8> = Vec::new();
    while pos < limit {
        f.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
        let want = chunk.min(limit - pos) as usize;
        let mut data = tail.clone();
        let mut buf = vec![0u8; want];
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        buf.truncate(n);
        data.extend_from_slice(&buf);
        if !find_ecec(&data).is_empty() {
            return Ok(true);
        }
        if data.len() <= overlap {
            break;
        }
        tail = data[data.len() - overlap..].to_vec();
        pos += (data.len() - overlap) as u64;
    }
    Ok(false)
}

/// ECEC-less (pre-CE3) flat ROM: structural ROMHDR scan over the
/// first ECEC_SCAN_LIMIT bytes, same bound as the ECEC scan.
fn scan_structural_romhdr(path: &str, size: u64) -> Result<bool, String> {
    let limit = size.min(ECEC_SCAN_LIMIT) as usize;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = vec![0u8; limit];
    let n = f.read(&mut data).map_err(|e| e.to_string())?;
    data.truncate(n);
    Ok(find_romhdr_structural(&data).is_some())
}

fn str_arr(items: &[String]) -> Json {
    Json::Arr(items.iter().map(|s| Json::Str(s.clone())).collect())
}

pub fn detect_input(path: &str) -> Result<Json, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .len();
    let mut tried: Vec<String> = Vec::new();
    let mut evidence: Vec<String> = Vec::new();
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut head = vec![0u8; MSFLSH50_OFFSET + 64];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    drop(f);

    let mut result = Json::Obj(vec![
        ("size".into(), Json::Num(size.to_string())),
        ("tried".into(), Json::Arr(Vec::new())),
        ("evidence".into(), Json::Arr(Vec::new())),
    ]);
    let finish = |result: &mut Json,
                  tried: &[String],
                  evidence: &[String]| {
        result.set("tried", str_arr(tried));
        result.set("evidence", str_arr(evidence));
    };

    tried.push("B000FF magic 'B000FF\\n' at offset 0".into());
    if head.starts_with(B000FF_MAGIC) {
        evidence.push("B000FF magic at offset 0".into());
        result.set("kind", Json::str("b000ff"));
        result.set("degraded", Json::Bool(true));
        result.set("mbr_partitions", Json::Null);
        result.set("imgfs", Json::Null);
        result.set("nand_probe", Json::Null);
        result.set(
            "not_examined",
            Json::Arr(vec![fat_not_examined(), boot_not_examined()]),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    tried.push("MBR signature 55 AA at offset 510".into());
    let mbr = head.len() >= 512 && &head[510..512] == b"\x55\xaa";
    if mbr {
        let parts = parse_mbr(&head).unwrap_or_default();
        evidence.push(format!(
            "MBR signature at offset 510; partition types: {}",
            parts
                .iter()
                .map(|p| format!("{:#x}", p.ptype))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        result.set(
            "mbr_partitions",
            Json::Arr(
                parts
                    .iter()
                    .map(|p| {
                        Json::Obj(vec![
                            ("index".into(), Json::int(p.index as i64)),
                            (
                                "type".into(),
                                Json::Str(format!("{:#x}", p.ptype)),
                            ),
                            (
                                "offset".into(),
                                Json::Num(p.offset().to_string()),
                            ),
                            ("size".into(), Json::Num(p.size().to_string())),
                        ])
                    })
                    .collect(),
            ),
        );
        tried.push(
            "MSFLSH50 header at offset 0x200; MBR partition type 0x25 (imgfs)"
                .into(),
        );
        if is_imgfs(&head)
            || parts.iter().any(|p| p.ptype == IMGFS_PARTITION_TYPE)
        {
            evidence.push(format!(
                "IMGFS marker: {}",
                if is_imgfs(&head) {
                    "MSFLSH50 header at offset 0x200"
                } else {
                    "MBR partition of type 0x25"
                }
            ));
            result.set("kind", Json::str("imgfs"));
            result.set("degraded", Json::Bool(true));
            result.set("imgfs", imgfs_status());
            result.set("nand_probe", Json::Null);
            result.set(
                "not_examined",
                Json::Arr(vec![imgfs_not_examined()]),
            );
            finish(&mut result, &tried, &evidence);
            return Ok(result);
        }
        tried.push("MBR partition type 0x10 (OS image)".into());
        if parts.iter().any(|p| p.ptype == 0x10) {
            evidence.push("MBR partition of type 0x10 (OS image)".into());
            result.set("kind", Json::str("emmc-mbr"));
            result.set("degraded", Json::Bool(false));
            result.set("imgfs", Json::Null);
            result.set("nand_probe", Json::Null);
            result.set("not_examined", Json::Arr(Vec::new()));
            finish(&mut result, &tried, &evidence);
            return Ok(result);
        }
        result.set("kind", Json::str("mbr-no-os"));
        result.set("degraded", Json::Bool(false));
        result.set("imgfs", Json::Null);
        result.set("nand_probe", Json::Null);
        result.set("not_examined", Json::Arr(Vec::new()));
        result.set(
            "note",
            Json::str("MBR present but no type-0x10 OS partition: the OS image is parsed from the flat fallback, and the FAT partitions in the MBR are still walked — coverage is full, only the OS location differs"),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    tried.push("MSFLSH50 header at offset 0x200 (no MBR)".into());
    if is_imgfs(&head) {
        evidence.push("MSFLSH50 header at offset 0x200".into());
        result.set("kind", Json::str("imgfs"));
        result.set("degraded", Json::Bool(true));
        result.set("mbr_partitions", Json::Null);
        result.set("imgfs", imgfs_status());
        result.set("nand_probe", Json::Null);
        result.set(
            "not_examined",
            Json::Arr(vec![
                imgfs_not_examined(),
                fat_not_examined(),
                boot_not_examined(),
            ]),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    tried.push(format!(
        "ECEC marker in the first {} MiB",
        ECEC_SCAN_LIMIT >> 20
    ));
    if scan_ecec(path, size)? {
        evidence.push(format!(
            "plausible ECEC marker (pTOC VA in the CE kernel range) within the first {} MiB",
            ECEC_SCAN_LIMIT >> 20
        ));
        result.set("kind", Json::str("flat-xip"));
        result.set("degraded", Json::Bool(true));
        result.set("mbr_partitions", Json::Null);
        result.set("imgfs", Json::Null);
        result.set("nand_probe", Json::Null);
        result.set(
            "not_examined",
            Json::Arr(vec![fat_not_examined(), boot_not_examined()]),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    tried.push(format!(
        "structural ROMHDR scan (ECEC-less ROM) in the first {} MiB",
        ECEC_SCAN_LIMIT >> 20
    ));
    if scan_structural_romhdr(path, size)? {
        evidence.push(
            "ROMHDR whose TOC resolves printable module names, a \
             majority of them executable (.dll/.exe) names; no ECEC \
             marker (pre-CE3-style flat ROM)"
                .into(),
        );
        result.set("kind", Json::str("flat-xip"));
        result.set("degraded", Json::Bool(true));
        result.set("mbr_partitions", Json::Null);
        result.set("imgfs", Json::Null);
        result.set("nand_probe", Json::Null);
        result.set(
            "not_examined",
            Json::Arr(vec![fat_not_examined(), boot_not_examined()]),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    tried.push(
        "raw-NAND geometry probe (page+spare divisibility + sampled spare-area structure)"
            .into(),
    );
    let probe = probe_nand_geometry(path)?;
    result.set("nand_probe", probe.clone());
    result.set("mbr_partitions", Json::Null);
    result.set("imgfs", Json::Null);
    if probe.get("verdict").and_then(|v| v.as_str())
        == Some("consistent-with")
    {
        let candidates = probe
            .get("candidates")
            .and_then(|v| v.as_arr())
            .unwrap_or(&[]);
        let best = candidates
            .iter()
            .find(|c| {
                c.get("consistent_with_nand")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            })
            .cloned()
            .unwrap_or(Json::Null);
        let get = |k: &str| {
            best.get(k)
                .map(|v| match v {
                    Json::Str(s) => s.clone(),
                    Json::Num(n) => n.clone(),
                    _ => String::new(),
                })
                .unwrap_or_default()
        };
        evidence.push(format!(
            "file size divides by the {} NAND geometry ({} pages) and {}/{} sampled spare areas are all-0xFF (erased flash)",
            get("geometry"),
            get("pages"),
            get("spare_all_ff"),
            get("sampled_spares")
        ));
        let winners: Vec<&Json> = probe
            .get("strip_sniff")
            .and_then(|v| v.as_arr())
            .unwrap_or(&[])
            .iter()
            .filter(|s| {
                s.get("hits")
                    .and_then(|h| h.as_arr())
                    .map(|h| !h.is_empty())
                    .unwrap_or(false)
            })
            .collect();
        let hits_of = |s: &Json| -> Vec<String> {
            s.get("hits")
                .and_then(|h| h.as_arr())
                .unwrap_or(&[])
                .iter()
                .filter_map(|h| h.as_str().map(|x| x.to_string()))
                .collect()
        };
        if winners.len() == 1 {
            evidence.push(format!(
                "strip-and-sniff: only the {} geometry makes the stripped prefix parse as a real image ({}); confirm with 'strip-nand' and let the flat-XIP parser accept or reject the result",
                winners[0]
                    .get("geometry")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                hits_of(winners[0]).join(", ")
            ));
        } else if winners.len() > 1 {
            let parts: Vec<String> = winners
                .iter()
                .map(|w| {
                    format!(
                        "{}: {}",
                        w.get("geometry")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        hits_of(w).join(", ")
                    )
                })
                .collect();
            evidence.push(format!(
                "strip-and-sniff: several geometries make the stripped prefix parse ({}); geometry still ambiguous",
                parts.join("; ")
            ));
        }
        result.set("kind", Json::str("nand-probable"));
        result.set("degraded", Json::Bool(true));
        result.set(
            "not_examined",
            Json::Arr(vec![not_examined(
                "everything",
                "raw NAND dump (probable): no container magic, no MBR, no ECEC marker — nothing in this file can be parsed without caller-supplied geometry and an OOB strip; see the 'nand_probe' record",
            )]),
        );
        finish(&mut result, &tried, &evidence);
        return Ok(result);
    }
    evidence.push(
        "no container magic, no MBR, no ECEC marker, and the NAND probe found no consistent geometry"
            .into(),
    );
    result.set("kind", Json::str("unknown"));
    result.set("degraded", Json::Bool(true));
    result.set(
        "not_examined",
        Json::Arr(vec![not_examined(
            "everything",
            &format!(
                "unrecognised input: no B000FF magic, no MBR, no MSFLSH50 header, no ECEC marker in the first {} MiB, and the NAND probe found no consistent geometry",
                ECEC_SCAN_LIMIT >> 20
            ),
        )]),
    );
    finish(&mut result, &tried, &evidence);
    Ok(result)
}

// ---------------------------------------------------------------------------
// Raw NAND geometry probe / strip (formats/nand.py)
// ---------------------------------------------------------------------------

pub const NAND_GEOMETRIES: [(u64, u64, &str); 7] = [
    (512, 16, "512+16"),
    (2048, 64, "2048+64"),
    (2048, 128, "2048+128"),
    (4096, 128, "4096+128"),
    (4096, 224, "4096+224"),
    (4096, 256, "4096+256"),
    (8192, 448, "8192+448"),
];

const SAMPLE_PAGES: u64 = 32;
const ALL_FF_FRACTION: f64 = 0.25;
const MOSTLY_FF_FRACTION: f64 = 0.5;
const MOSTLY_FF_BYTES: f64 = 0.9;
const SNIFF_STRIPPED_BYTES: usize = 1 << 20;

fn pages_per_block_default(page: u64, spare: u64) -> Option<u64> {
    match (page, spare) {
        (512, 16) => Some(32),
        (2048, 64) | (2048, 128) | (4096, 128) | (4096, 224)
        | (4096, 256) | (8192, 448) => Some(64),
        _ => None,
    }
}

pub fn parse_nand_geometry(spec: &str) -> Result<(u64, u64), String> {
    let bad = || {
        format!(
            "bad NAND geometry {spec:?}: expected 'PAGE+SPARE', e.g. '2048+64'"
        )
    };
    let (page_s, spare_s) = spec.trim().split_once('+').ok_or_else(bad)?;
    let page: u64 = page_s.trim().parse().map_err(|_| bad())?;
    let spare: u64 = spare_s.trim().parse().map_err(|_| bad())?;
    if !NAND_GEOMETRIES
        .iter()
        .any(|(p, s, _)| *p == page && *s == spare)
    {
        let known = NAND_GEOMETRIES
            .iter()
            .map(|(_, _, label)| *label)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "unknown NAND geometry {spec:?}: known geometries are {known}"
        ));
    }
    Ok((page, spare))
}

struct SpareSample {
    sampled: u64,
    all_ff: u64,
    mostly_ff: u64,
    all_zero: u64,
}

fn sample_spares(
    f: &mut std::fs::File,
    size: u64,
    page: u64,
    spare: u64,
) -> SpareSample {
    let unit = page + spare;
    let total_pages = size / unit;
    if total_pages == 0 {
        return SpareSample {
            sampled: 0,
            all_ff: 0,
            mostly_ff: 0,
            all_zero: 0,
        };
    }
    let indices: Vec<u64> = if total_pages <= SAMPLE_PAGES {
        (0..total_pages).collect()
    } else {
        let step = total_pages as f64 / SAMPLE_PAGES as f64;
        let mut set: Vec<u64> = (0..SAMPLE_PAGES)
            .map(|i| ((i as f64 * step) as u64).min(total_pages - 1))
            .collect();
        set.sort_unstable();
        set.dedup();
        set
    };
    let (mut all_ff, mut mostly_ff, mut all_zero) = (0, 0, 0);
    for idx in &indices {
        if f.seek(SeekFrom::Start(idx * unit + page)).is_err() {
            continue;
        }
        let mut s = vec![0u8; spare as usize];
        if f.read_exact(&mut s).is_err() {
            continue;
        }
        if s.iter().all(|b| *b == 0xFF) {
            all_ff += 1;
        } else if s.iter().filter(|b| **b == 0xFF).count() as f64
            >= MOSTLY_FF_BYTES * spare as f64
        {
            mostly_ff += 1;
        } else if s.iter().all(|b| *b == 0) {
            all_zero += 1;
        }
    }
    SpareSample {
        sampled: indices.len() as u64,
        all_ff,
        mostly_ff,
        all_zero,
    }
}

/// Iterate data pages, skipping bad blocks when requested.
/// Returns `(pages, bad_blocks)` where pages are `(index, data)`.
fn iter_data_pages(
    path: &str,
    page: u64,
    spare: u64,
    pages_total: u64,
    pages_per_block: Option<u64>,
    skip_bad_blocks: bool,
    max_bytes: Option<usize>,
) -> Result<(Vec<(u64, Vec<u8>)>, u64), String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bad_blocks = 0u64;
    let mut skip_until: i64 = -1;
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut total = 0usize;
    for idx in 0..pages_total {
        let mut data = vec![0u8; page as usize];
        if f.read_exact(&mut data).is_err() {
            break;
        }
        let mut spare_bytes = vec![0u8; spare as usize];
        if f.read_exact(&mut spare_bytes).is_err() {
            break;
        }
        if (idx as i64) < skip_until {
            continue;
        }
        if skip_bad_blocks {
            if let Some(ppb) = pages_per_block {
                if ppb > 0
                    && idx % ppb == 0
                    && !spare_bytes.is_empty()
                    && spare_bytes[0] != 0xFF
                {
                    bad_blocks += 1;
                    skip_until = (idx + ppb) as i64;
                    continue;
                }
            }
        }
        total += data.len();
        out.push((idx, data));
        if let Some(max) = max_bytes {
            if total >= max {
                break;
            }
        }
    }
    Ok((out, bad_blocks))
}

pub fn strip_nand(
    path: &str,
    out_path: &str,
    page: u64,
    spare: u64,
    pages_per_block: Option<u64>,
    skip_bad_blocks: bool,
) -> Result<Json, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .len();
    let unit = page + spare;
    if size < unit {
        return Err(format!(
            "file is {size} bytes, smaller than one NAND unit ({unit} bytes for {page}+{spare}); nothing to strip"
        ));
    }
    let mut ppb = pages_per_block;
    if skip_bad_blocks {
        if ppb.is_none() {
            ppb = pages_per_block_default(page, spare);
        }
        if ppb.is_none() {
            return Err(format!(
                "no default pages-per-block for {page}+{spare}: pass pages_per_block explicitly or strip with skip_bad_blocks=False"
            ));
        }
        if ppb == Some(0) {
            return Err("pages_per_block must be positive".into());
        }
    }
    let pages_total = size / unit;
    let (pages, bad_blocks) =
        iter_data_pages(path, page, spare, pages_total, ppb, skip_bad_blocks, None)?;
    let mut out = std::fs::File::create(out_path)
        .map_err(|e| e.to_string())?;
    let mut pages_written = 0u64;
    let mut bytes_written = 0u64;
    for (_idx, data) in &pages {
        out.write_all(data).map_err(|e| e.to_string())?;
        pages_written += 1;
        bytes_written += data.len() as u64;
    }
    let trailing_partial = size % unit != 0;
    if trailing_partial {
        // Python reads the next `page` bytes after the whole units
        // from the same stream position the iterator left (it read
        // every unit, including skipped ones).
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(pages_total * unit))
            .map_err(|e| e.to_string())?;
        let mut tail = vec![0u8; page as usize];
        let n = f.read(&mut tail).map_err(|e| e.to_string())?;
        tail.truncate(n);
        if !tail.is_empty() {
            out.write_all(&tail).map_err(|e| e.to_string())?;
            pages_written += 1;
            bytes_written += tail.len() as u64;
        }
    }
    Ok(Json::Obj(vec![
        ("geometry".into(), Json::Str(format!("{page}+{spare}"))),
        ("page_bytes".into(), Json::Num(page.to_string())),
        ("spare_bytes".into(), Json::Num(spare.to_string())),
        (
            "pages_per_block".into(),
            ppb.map(|v| Json::Num(v.to_string())).unwrap_or(Json::Null),
        ),
        ("skip_bad_blocks".into(), Json::Bool(skip_bad_blocks)),
        ("pages_total".into(), Json::Num(pages_total.to_string())),
        (
            "pages_written".into(),
            Json::Num(pages_written.to_string()),
        ),
        (
            "bad_blocks_skipped".into(),
            Json::Num(bad_blocks.to_string()),
        ),
        (
            "trailing_partial_page".into(),
            Json::Bool(trailing_partial),
        ),
        (
            "bytes_written".into(),
            Json::Num(bytes_written.to_string()),
        ),
        ("input_size".into(), Json::Num(size.to_string())),
    ]))
}

fn sniff_prefix(data: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    if data.len() >= 512 && &data[510..512] == b"\x55\xaa" {
        hits.push("mbr-signature".into());
    }
    if !find_ecec(data).is_empty() {
        hits.push("ecec-marker".into());
    }
    if data.len() >= 64 && &data[..2] == b"MZ" {
        let e_lfanew =
            u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
        if e_lfanew > 0
            && e_lfanew < data.len() - 4
            && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
        {
            hits.push("pe-mz".into());
        }
    }
    hits
}

fn stripped_prefix(
    path: &str,
    page: u64,
    spare: u64,
    max_bytes: usize,
    pages_per_block: Option<u64>,
    skip_bad_blocks: bool,
) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .len();
    let unit = page + spare;
    let (pages, _) = iter_data_pages(
        path,
        page,
        spare,
        size / unit,
        pages_per_block,
        skip_bad_blocks,
        Some(max_bytes),
    )?;
    let mut out = Vec::new();
    for (_idx, data) in pages {
        out.extend_from_slice(&data);
        if out.len() >= max_bytes {
            break;
        }
    }
    out.truncate(max_bytes);
    Ok(out)
}

pub fn sniff_stripped_geometry(path: &str) -> Result<Vec<Json>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .len();
    let mut results = Vec::new();
    for (page, spare, label) in NAND_GEOMETRIES {
        let unit = page + spare;
        if size % unit != 0 {
            continue;
        }
        let ppb = pages_per_block_default(page, spare);
        let prefix =
            stripped_prefix(path, page, spare, SNIFF_STRIPPED_BYTES, ppb, true)?;
        results.push(Json::Obj(vec![
            ("geometry".into(), Json::str(label)),
            ("page_bytes".into(), Json::Num(page.to_string())),
            ("spare_bytes".into(), Json::Num(spare.to_string())),
            ("pages".into(), Json::Num((size / unit).to_string())),
            ("hits".into(), str_arr(&sniff_prefix(&prefix))),
        ]));
    }
    Ok(results)
}

/// Python `round(x, 3)` rendered as JSON number text.
fn round3(x: f64) -> Json {
    let r = (x * 1000.0).round() / 1000.0;
    if r == r.trunc() {
        Json::Num(format!("{r:.1}"))
    } else {
        let mut s = format!("{r:.3}");
        while s.ends_with('0') {
            s.pop();
        }
        Json::Num(s)
    }
}

pub fn probe_nand_geometry(path: &str) -> Result<Json, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .len();
    let mut candidates: Vec<Json> = Vec::new();
    let mut best_found = false;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    for (page, spare, label) in NAND_GEOMETRIES {
        let unit = page + spare;
        if size % unit != 0 {
            continue;
        }
        let spares = sample_spares(&mut f, size, page, spare);
        let sampled = spares.sampled;
        let all_ff_frac = if sampled > 0 {
            spares.all_ff as f64 / sampled as f64
        } else {
            0.0
        };
        let mostly_frac = if sampled > 0 {
            (spares.all_ff + spares.mostly_ff) as f64 / sampled as f64
        } else {
            0.0
        };
        let consistent =
            all_ff_frac >= ALL_FF_FRACTION || mostly_frac >= MOSTLY_FF_FRACTION;
        candidates.push(Json::Obj(vec![
            ("geometry".into(), Json::str(label)),
            ("page_bytes".into(), Json::Num(page.to_string())),
            ("spare_bytes".into(), Json::Num(spare.to_string())),
            ("size_divides".into(), Json::Bool(true)),
            ("pages".into(), Json::Num((size / unit).to_string())),
            ("sampled_spares".into(), Json::Num(sampled.to_string())),
            (
                "spare_all_ff".into(),
                Json::Num(spares.all_ff.to_string()),
            ),
            (
                "spare_mostly_ff".into(),
                Json::Num(spares.mostly_ff.to_string()),
            ),
            (
                "spare_all_zero".into(),
                Json::Num(spares.all_zero.to_string()),
            ),
            ("spare_all_ff_fraction".into(), round3(all_ff_frac)),
            ("consistent_with_nand".into(), Json::Bool(consistent)),
        ]));
        if consistent && !best_found {
            best_found = true;
        }
    }
    drop(f);
    let verdict = if best_found {
        "consistent-with"
    } else if !candidates.is_empty() {
        "inconclusive"
    } else {
        "no-geometry-matches"
    };
    let strip_sniff = if candidates.is_empty() {
        Vec::new()
    } else {
        sniff_stripped_geometry(path)?
    };
    Ok(Json::Obj(vec![
        ("size".into(), Json::Num(size.to_string())),
        ("candidates".into(), Json::Arr(candidates)),
        ("strip_sniff".into(), Json::Arr(strip_sniff)),
        ("verdict".into(), Json::str(verdict)),
        (
            "warning".into(),
            Json::str("A probe is not an identification: geometry is not stored in a NAND dump, several geometries can divide one size, and this probe cannot distinguish a dump with OOB stripped from one with OOB present, identify the ECC algorithm, or find the bad-block / FTL remap tables.  Parsing a raw NAND dump from a probe alone would silently mis-align everything after the first page on a wrong guess, so this tool refuses to parse raw NAND dumps.  What parsing would need: caller-supplied geometry, an OOB strip + bad-block skip, and a real dump with known geometry to verify against."),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_structural_rom_without_ecec_or_nk() {
        // Synthetic pre-CE3-style flat ROM: ROMHDR + TOC, no ECEC
        // marker, no nk.exe. Must classify flat-xip, not unknown.
        let physfirst: u32 = 0x8000_0000;
        let names: [&[u8]; 3] = [b"kernel.dll", b"coredll.dll", b"gwes.exe"];
        let mut data = vec![0u8; 0x4000];
        let hdr = 0x1000usize;
        data[hdr + 8..hdr + 12].copy_from_slice(&physfirst.to_le_bytes());
        data[hdr + 12..hdr + 16]
            .copy_from_slice(&(physfirst + 0x4000).to_le_bytes());
        data[hdr + 16..hdr + 20]
            .copy_from_slice(&(names.len() as u32).to_le_bytes());
        let mut name_off = 0x2000usize;
        for (i, name) in names.iter().enumerate() {
            let e = hdr + 84 + i * 32;
            data[e + 0x10..e + 0x14]
                .copy_from_slice(&(physfirst + name_off as u32).to_le_bytes());
            data[name_off..name_off + name.len()].copy_from_slice(name);
            name_off += name.len() + 1;
        }
        let path = std::env::temp_dir()
            .join(format!("wince-detect-synth-{}.bin", std::process::id()));
        std::fs::write(&path, &data).unwrap();
        let det = detect_input(&path.to_string_lossy()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(det.get("kind").and_then(|v| v.as_str()), Some("flat-xip"));
    }
}
