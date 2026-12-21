//! Unified CLI for the Windows CE Firmware / ROM Analyzer.
//!
//! One command runs the whole pipeline end to end:
//!
//! ```text
//! wince-analyzer analyze emmc.img --out kit/
//! ```
//!
//! Stages (each runnable alone, and resumable from a stage):
//!
//! ```text
//! parse     parse the image (MBR, XIP ROM TOC, model string)
//! extract   build the FAT inventory (all FAT partitions, hashed)
//! infer     infer export signatures from the code
//! coverage  exhaustive binary inventory (boot blob, EXEs, ROM
//!           files, NAND PEs by real PE header, diag-NK search)
//! generate  write the per-device SDK kit
//! verify    verify the generated kit
//! ```
//!
//! Defaults are deliberately general: the inference stage is RUN
//! fresh for the input image by default (`--inference` only skips
//! that work when the caller supplies a pre-computed file for THIS
//! image; `--no-infer` generates in stub mode with every export
//! unknown).  No inference file, model string, offset or module name
//! is ever baked in — everything is derived from the input image at
//! runtime.
//!
//! Intermediate JSON files are written under `<out>/intermediates/`
//! for debugging / audit / resume, but the default run never requires
//! them as inputs.  `--only <stage,...>` runs selected stages and
//! `--from <stage>` resumes from saved intermediates.
//!
//! Offline at runtime: no network, no API, no LLM.  The only optional
//! external tool is `clang` for the verify stage's header-compile
//! check (and `mdir` for the optional FAT cross-check); both are
//! reported as skipped, never silently faked, when absent.
//!
//! Ported from `cli.py`.  Subcommands: analyze / extract / infer /
//! generate / verify / coverage / info / strip-nand, with the same
//! flags, validation, exit codes (0 ok, 1 verify fail, 2 usage /
//! input error) and JSON output shapes as the Python CLI.

use crate::bootblob::parse_boot_partition;
use crate::coverage::{build_exhaustive_inventory, NAND_FAT_TYPES};
use crate::detect::{
    detect_input, parse_nand_geometry, strip_nand, DEGRADED_KINDS,
};
use crate::fat::{parse_mbr_partitions, FatVolume};
use crate::generate::{generate_kit, load_inference, AnalyzeOptions};
use crate::infer_run::{run_inference, InferOptions};
use crate::model::Json;
use crate::naming::{CONVENTIONS, DEFAULT_CONVENTION};
use crate::romimage::parse_emmc;
use crate::sha256::{sha256_file, sha256_hex, Sha256};
use crate::verify::verify_kit;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const TOOL_VERSION: &str = "wince-analyzer 1.0";
pub const STAGES: [&str; 6] = [
    "parse", "extract", "infer", "coverage", "generate", "verify",
];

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

fn write_json(path: &Path, value: &Json) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Python _write_json: indent=1, sort_keys=True, ensure_ascii=False.
    std::fs::write(path, value.to_pretty(true, false))
        .map_err(|e| e.to_string())
}

fn load_json(path: &Path) -> Result<Json, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    Json::parse(&text)
}

/// UTC now in Python `datetime.now(timezone.utc).isoformat()` form
/// (`2026-12-14T03:55:51.123456+00:00`; microseconds omitted when 0).
fn utcnow() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let micros = dur.subsec_micros();
    let (days, tod) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    if micros == 0 {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
    } else {
        format!(
            "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{micros:06}+00:00"
        )
    }
}

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian
/// (Howard Hinnant's civil_from_days).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// input validation (round 5 hardening)
//
// These checks run BEFORE any stage does work, so a typo'd path or a
// contradictory flag fails in seconds with a message naming the stage
// and the fix — instead of failing minutes later (after parse/extract)
// or silently doing the wrong thing.  They only reject inputs that
// would fail (or be silently ignored) later; every valid run passes
// them unchanged, so pipeline output is unaffected.
// ---------------------------------------------------------------------------

fn check_image(path: &Path, stage: &str) -> Result<(), String> {
    // The input must be an existing, non-empty file.
    if !path.exists() {
        return Err(format!(
            "{stage}: image not found: {} — pass the path to an eMMC \
             dump, a flat ROM image, or a B000FF .bin",
            path.display()
        ));
    }
    if !path.is_file() {
        return Err(format!(
            "{stage}: image is not a file: {} — pass a file, not a \
             directory",
            path.display()
        ));
    }
    if path.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(format!(
            "{stage}: image is empty (0 bytes): {} — pass a real image \
             file",
            path.display()
        ));
    }
    Ok(())
}

fn check_out_dir(out: &Path, stage: &str) -> Result<(), String> {
    // --out must be a directory (or a path that can become one).
    if out.exists() && !out.is_dir() {
        return Err(format!(
            "{stage}: --out {} exists and is not a directory — pass a \
             directory path",
            out.display()
        ));
    }
    Ok(())
}

fn check_limit(limit: i64, stage: &str) -> Result<(), String> {
    // --limit-modules must be 0 (all modules) or positive.
    //
    // A negative value used to slip through: `modules[: -1]` silently
    // drops the last module(s) instead of limiting anything.
    if limit < 0 {
        return Err(format!(
            "{stage}: --limit-modules {limit} is negative — use 0 (all \
             modules) or a positive count"
        ));
    }
    Ok(())
}

fn check_screen(screen: &str, stage: &str) -> Result<(), String> {
    // --screen must be WIDTHxHEIGHT or 'unknown' (it is copied
    // verbatim into the kit's profile.txt).
    let ok = screen == "unknown" || {
        match screen.split_once('x') {
            Some((w, h)) => {
                !w.is_empty()
                    && !h.is_empty()
                    && w.bytes().all(|b| b.is_ascii_digit())
                    && h.bytes().all(|b| b.is_ascii_digit())
            }
            None => false,
        }
    };
    if !ok {
        return Err(format!(
            "{stage}: --screen '{screen}' is not WIDTHxHEIGHT (e.g. \
             800x480) or 'unknown'"
        ));
    }
    Ok(())
}

fn check_file_arg(
    path: &str,
    flag: &str,
    stage: &str,
    fix: &str,
) -> Result<PathBuf, String> {
    // An explicitly passed input file must exist and be a file.
    let p = PathBuf::from(path);
    if !p.exists() {
        return Err(format!("{stage}: {flag} file not found: {path} — {fix}"));
    }
    if !p.is_file() {
        return Err(format!("{stage}: {flag} is not a file: {path} — {fix}"));
    }
    Ok(p)
}

fn validate_json_file(
    path: &str,
    flag: &str,
    stage: &str,
    kind: &str,
    fix: &str,
) -> Result<Json, String> {
    // Check an explicitly passed JSON file parses to the expected
    // top-level shape ('object' or 'list').  Returns the parsed
    // value.  Errors naming the stage and the fix.
    let p = check_file_arg(path, flag, stage, fix)?;
    let raw = std::fs::read_to_string(&p)
        .map_err(|e| e.to_string())
        .and_then(|text| Json::parse(&text))
        .map_err(|exc| {
            format!(
                "{stage}: {flag} file {path} does not parse as JSON: \
                 {exc} — {fix}"
            )
        })?;
    let ok = if kind == "object" {
        matches!(raw, Json::Obj(_))
    } else {
        matches!(raw, Json::Arr(_))
    };
    if !ok {
        return Err(format!(
            "{stage}: {flag} file {path} is not a JSON {kind} — {fix}"
        ));
    }
    Ok(raw)
}

fn validate_inference(path: &str, stage: &str) -> Result<(), String> {
    // --inference must exist and be a structurally valid inference
    // file (checked with the generator's own loader, so a malformed
    // file fails here instead of after the parse/extract stages).
    check_file_arg(
        path,
        "--inference",
        stage,
        "pass the inference JSON built for THIS image, or omit \
         --inference to run the infer stage fresh",
    )?;
    load_inference(Some(path))
        .map(|_| ())
        .map_err(|exc| format!("{stage}: --inference: {exc}"))
}

fn validate_fat_inventory(path: &str, stage: &str) -> Result<(), String> {
    // --fat-inventory must be a JSON list of rows with path/size
    // (the shape the generator reads, checked before any stage runs).
    let rows = validate_json_file(
        path,
        "--fat-inventory",
        stage,
        "list",
        "pass the FAT inventory JSON from a previous extract stage, or \
         omit --fat-inventory to rebuild it",
    )?;
    if let Json::Arr(rows) = &rows {
        for (i, row) in rows.iter().enumerate() {
            if !matches!(row, Json::Obj(_))
                || row.get("path").is_none()
                || row.get("size").is_none()
            {
                return Err(format!(
                    "{stage}: --fat-inventory row {i} has no \
                     'path'/'size' — pass the FAT inventory JSON from a \
                     previous extract stage, or omit --fat-inventory to \
                     rebuild it"
                ));
            }
        }
    }
    Ok(())
}

fn validate_retired_conflicts(path: &str, stage: &str) -> Result<(), String> {
    // --retired-conflicts must be a JSON object (the ablation file).
    validate_json_file(
        path,
        "--retired-conflicts",
        stage,
        "object",
        "pass the dict-run ablation file \
         (work/ablation/inference-v4-dict.json), or omit it to restore \
         no competing forms",
    )
    .map(|_| ())
}

fn validate_common_inputs(
    stage: &str,
    inference: Option<&str>,
    fat_inventory: Option<&str>,
    retired_conflicts: Option<&str>,
    screen: Option<&str>,
) -> Result<(), String> {
    // Up-front checks shared by `analyze` and `generate`.
    //
    // Deliberately NOT checked here: --nand-evidence.  The generator
    // treats an unreadable NAND evidence file as a warning and
    // continues without it (generate: load_nand_callsites), so
    // failing fast on it here would change that behaviour.
    if let Some(p) = inference {
        validate_inference(p, stage)?;
    }
    if let Some(p) = fat_inventory {
        validate_fat_inventory(p, stage)?;
    }
    if let Some(p) = retired_conflicts {
        validate_retired_conflicts(p, stage)?;
    }
    if let Some(s) = screen {
        check_screen(s, stage)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// stage: parse
// ---------------------------------------------------------------------------

fn detailed_parse_error(image: &Path, exc: &str) -> String {
    // Append input-detection facts to a parse failure (round 7).
    //
    // A bare `no XIP region found` tells the caller nothing about
    // what the file actually is.  The detector names what was tried
    // (B000FF magic, MBR, MSFLSH50, ECEC, NAND probe), what matched,
    // and what the tool handles — so an IMGFS-only dump, a raw NAND
    // dump, or random bytes each fail with their own reason instead
    // of the same generic message.  Detection failures fall back to
    // the original error, never mask it.
    let det = match detect_input(&image.to_string_lossy()) {
        Ok(det) => det,
        Err(_) => return exc.to_string(),
    };
    let kind = det.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let mut lines = vec![exc.to_string(), format!("input detection: kind={kind}")];
    let evidence: Vec<String> = det
        .get("evidence")
        .and_then(|v| v.as_arr())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if !evidence.is_empty() {
        lines.push(format!("evidence: {}", evidence.join("; ")));
    }
    let tried: Vec<String> = det
        .get("tried")
        .and_then(|v| v.as_arr())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    lines.push(format!("tried: {}", tried.join("; ")));
    if let Some(imgfs) = det.get("imgfs") {
        if !matches!(imgfs, Json::Null) {
            if let Some(reason) = imgfs.get("reason").and_then(|v| v.as_str())
            {
                lines.push(format!("imgfs: {reason}"));
            }
        }
    }
    if let Some(probe) = det.get("nand_probe") {
        if !matches!(probe, Json::Null) {
            let candidates: Vec<Json> = probe
                .get("candidates")
                .and_then(|v| v.as_arr())
                .map(|a| a.to_vec())
                .unwrap_or_default();
            for cand in &candidates {
                let get_s = |k: &str| {
                    cand.get(k).and_then(|v| v.as_str()).unwrap_or("")
                };
                let get_i = |k: &str| {
                    cand.get(k).and_then(|v| v.as_i64()).unwrap_or(0)
                };
                let consistent = cand
                    .get("consistent_with_nand")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                lines.push(format!(
                    "nand probe: {}: file size divides ({} pages); \
                     sampled spare areas: {}/{} all-0xFF — \
                     consistent_with_nand={}",
                    get_s("geometry"),
                    get_i("pages"),
                    get_i("spare_all_ff"),
                    get_i("sampled_spares"),
                    if consistent { "True" } else { "False" },
                ));
            }
            if candidates.is_empty() {
                lines.push(
                    "nand probe: file size divides by no known \
                     page+spare geometry"
                        .into(),
                );
            }
            lines.push(
                "nand probe: geometry is not stored in a raw NAND dump \
                 and a probe alone cannot be trusted; raw NAND dumps \
                 are refused (use strip-nand with known geometry)"
                    .into(),
            );
        }
    }
    lines.push(
        "this tool handles: an eMMC dump (MBR, type-0x10 OS \
         partition), a B000FF .bin, a flat .nb0 / XIP ROM (ECEC \
         marker or structural ROMHDR in the first 64 MiB); a \
         WM6+ image's XIP part up \
         front is parsed, and its IMGFS filesystem is walked by the \
         coverage stage (scan_imgfs) once the XIP part parses"
            .into(),
    );
    lines.join("\n")
}

fn container_summary(
    container: &crate::b000ff::B000ffContainer,
    xip_regions: usize,
) -> Json {
    obj(vec![
        ("kind", Json::str("b000ff")),
        (
            "image_start",
            Json::Str(format!("{:#x}", container.image_start)),
        ),
        ("image_length", int(container.image_length as u64)),
        (
            "image_end",
            Json::Str(format!("{:#x}", container.image_end())),
        ),
        (
            "entry_point",
            Json::Str(format!("{:#x}", container.entry_point)),
        ),
        (
            "blocks",
            Json::Arr(
                container
                    .blocks
                    .iter()
                    .map(|b| {
                        obj(vec![
                            (
                                "address",
                                Json::Str(format!("{:#x}", b.address)),
                            ),
                            ("size", int(b.size as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "gaps",
            Json::Arr(
                container
                    .gaps
                    .iter()
                    .map(|(s, e)| {
                        obj(vec![
                            ("start", Json::Str(format!("{s:#x}"))),
                            ("end", Json::Str(format!("{e:#x}"))),
                            ("size", int(e - s)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "gap_fill",
            Json::Str(format!("{:#x}", crate::b000ff::GAP_FILL)),
        ),
        (
            "checksum_scheme",
            Json::Str(container.checksum_scheme.clone()),
        ),
        (
            "checksum_warnings",
            Json::Arr(
                container
                    .checksum_warnings
                    .iter()
                    .map(|s| Json::Str(s.clone()))
                    .collect(),
            ),
        ),
        ("trailing_padding", int(container.trailing_padding as u64)),
        ("xip_regions", int(xip_regions as u64)),
    ])
}

pub fn stage_parse(image: &Path, workdir: &Path) -> Result<Json, String> {
    // Parse MBR + XIP ROM; write parse.json. Returns the summary.
    let image_str = image.to_string_lossy().into_owned();
    let rom = parse_emmc(&image_str, None)
        .map_err(|exc| detailed_parse_error(image, &exc))?;
    let (partitions, mbr_error) = match parse_mbr_partitions(&image_str) {
        Ok(parts) => (
            Json::Arr(
                parts
                    .iter()
                    .map(|p| {
                        obj(vec![
                            ("index", int(p.index as u64)),
                            (
                                "type",
                                Json::Str(format!("{:#x}", p.type_code)),
                            ),
                            ("offset", int(p.offset_bytes())),
                            ("size", int(p.size_bytes())),
                        ])
                    })
                    .collect(),
            ),
            Json::Null,
        ),
        // MBR unreadable: record it.
        Err(exc) => (Json::Arr(Vec::new()), Json::Str(exc)),
    };
    let boot_info = match parse_boot_partition(&image_str) {
        Ok(boot) => obj(vec![
            ("present", Json::Bool(true)),
            ("partition", Json::Num(boot.partition_index.to_string())),
            ("offset", int(boot.offset)),
            ("size", int(boot.size as u64)),
            ("sha256", Json::Str(boot.sha256.clone())),
            ("signature_ok", Json::Bool(boot.signature_ok)),
            (
                "stmp_offsets",
                Json::Arr(
                    boot.stmp_offsets
                        .iter()
                        .map(|o| int(*o as u64))
                        .collect(),
                ),
            ),
            (
                "model_strings",
                Json::Arr(
                    boot.model_strings
                        .iter()
                        .map(|s| Json::Str(s.clone()))
                        .collect(),
                ),
            ),
            ("assessment", Json::Str(boot.payload_assessment.clone())),
        ]),
        Err(exc) => obj(vec![
            ("present", Json::Bool(false)),
            ("error", Json::Str(exc)),
        ]),
    };
    let mut summary = obj(vec![
        ("stage", Json::str("parse")),
        (
            "image",
            obj(vec![
                ("path", Json::Str(image_str.clone())),
                (
                    "size",
                    int(image.metadata().map(|m| m.len()).unwrap_or(0)),
                ),
                ("sha256", Json::Str(sha256_file(&image_str)?)),
            ]),
        ),
        ("model", Json::Str(rom.model.clone())),
        (
            "cpu_type",
            Json::Str(format!("{:#x}", rom.header.cpu_type)),
        ),
        ("load_base", Json::Str(format!("{:#x}", rom.load_base))),
        (
            "ram_start",
            Json::Str(format!("{:#x}", rom.header.ram_start)),
        ),
        ("ram_end", Json::Str(format!("{:#x}", rom.header.ram_end))),
        ("rom_modules", int(rom.modules.len() as u64)),
        ("rom_files", int(rom.files.len() as u64)),
        ("partitions", partitions),
        ("mbr_error", mbr_error),
        ("boot_blob", boot_info),
    ]);
    if let Some((container, xip_regions)) = &rom.container {
        // B000FF input: record the container facts (entry point,
        // gaps, checksum scheme) alongside the ROM summary.
        summary.set("container", container_summary(container, *xip_regions));
    }
    // Degraded-coverage mode (round 7): a non-v1 input labels
    // itself here — kind, what was detected, and which evidence
    // categories could not be examined.  Added ONLY when the input
    // is not a full v1 eMMC image, so a valid emmc.img parse.json
    // stays byte-identical.
    let detection = detect_input(&image_str)?;
    if detection.get("kind").and_then(|v| v.as_str()) != Some("emmc-mbr") {
        summary.set("input", detection);
    }
    if rom.xip_file_offset != 0 {
        // WM6-style image: the XIP region parsed from a nonzero
        // file offset (after the partition table).
        summary.set(
            "xip_file_offset",
            Json::Str(format!("{:#x}", rom.xip_file_offset)),
        );
    }
    write_json(&workdir.join("parse.json"), &summary)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// stage: extract (FAT inventory; same walk + hash, no mtools
// dependency)
// ---------------------------------------------------------------------------

fn fat_datetime_iso(
    dt: Option<(u32, u32, u32, u32, u32, u32)>,
) -> Json {
    match dt {
        Some((y, mo, d, h, mi, s)) => Json::Str(format!(
            "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}"
        )),
        None => Json::Null,
    }
}

fn hash_fat_file(vol: &mut FatVolume, entry: &crate::fat::FatEntry) -> Result<String, String> {
    // FatVolume.hash_file: sha256 over the file bytes, cluster by
    // cluster, truncated to the entry size.
    if entry.is_dir {
        return Err(format!("{}: is a directory", entry.path));
    }
    let mut h = Sha256::new();
    let mut remaining = entry.size as usize;
    if entry.size == 0 || entry.first_cluster < 2 {
        return Ok(h.hexdigest());
    }
    for cluster in vol.cluster_chain(entry.first_cluster)? {
        if remaining == 0 {
            break;
        }
        let data = vol.read_cluster(cluster)?;
        let take = remaining.min(data.len());
        h.update(&data[..take]);
        remaining -= take;
    }
    Ok(h.hexdigest())
}

/// Walk all FAT partitions, hash every file.
///
/// Returns (rows, summary).  Writes the full inventory JSON to
/// `out_json` and the summary next to it as
/// `fat-inventory-summary.json`.
pub fn build_fat_inventory(
    image: &Path,
    out_json: &Path,
    cross_check: bool,
) -> Result<(Vec<Json>, Json), String> {
    let image_str = image.to_string_lossy().into_owned();
    let parts = match parse_mbr_partitions(&image_str) {
        Ok(parts) => parts,
        Err(exc) => {
            // Degraded-coverage mode (round 7): a recognised non-MBR
            // container (B000FF .bin, flat XIP ROM, IMGFS image) has
            // no FAT partitions to walk, so the inventory is empty —
            // and says so, with the reason, instead of failing.  An
            // *unrecognised* input still errors: degrading there
            // would hide a corrupt/unsupported file behind an empty
            // result (the 512-zero-byte test pins this: it must stay
            // an error).
            let det = detect_input(&image_str)?;
            let kind = det
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !DEGRADED_KINDS.contains(&kind.as_str()) {
                return Err(exc);
            }
            let summary = obj(vec![
                ("partitions", Json::Obj(Vec::new())),
                ("files", int(0)),
                ("pe_files_by_header", Json::Null),
                ("coverage_mode", Json::str("partial")),
                ("input_kind", Json::Str(kind)),
                (
                    "not_examined",
                    det.get("not_examined").cloned().unwrap_or(Json::Null),
                ),
            ]);
            if let Some(parent) = out_json.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            // Python: json.dumps([], indent=1, ensure_ascii=False)
            std::fs::write(out_json, "[]").map_err(|e| e.to_string())?;
            let summary_path = out_json
                .parent()
                .map(|p| p.join("fat-inventory-summary.json"))
                .unwrap_or_else(|| PathBuf::from("fat-inventory-summary.json"));
            std::fs::write(&summary_path, summary.to_pretty(true, true))
                .map_err(|e| e.to_string())?;
            return Ok((Vec::new(), summary));
        }
    };
    let mut rows: Vec<Json> = Vec::new();
    let mut partitions_summary: Vec<(String, Json)> = Vec::new();
    for part in &parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        // Counter: values are ints except fat_type (int),
        // volume_label (str), cluster_count (int).
        let mut stats: Vec<(String, Json)> = Vec::new();
        let mut bump = |stats: &mut Vec<(String, Json)>, key: &str, by: u64| {
            match stats.iter_mut().find(|(k, _)| k == key) {
                Some((_, v)) => {
                    let cur = v.as_i64().unwrap_or(0) as u64;
                    *v = int(cur + by);
                }
                None => stats.push((key.to_string(), int(by))),
            }
        };
        let mut vol = FatVolume::open(
            &image_str,
            part.offset_bytes(),
            part.index as i64,
        )?;
        stats.push(("fat_type".into(), int(vol.boot.fat_type as u64)));
        stats.push((
            "volume_label".into(),
            Json::Str(vol.boot.volume_label.clone()),
        ));
        stats.push(("cluster_count".into(), int(vol.boot.cluster_count)));
        let entries = vol.walk()?;
        for entry in &entries {
            if entry.is_dir {
                bump(&mut stats, "dirs", 1);
                continue;
            }
            bump(&mut stats, "files", 1);
            bump(&mut stats, "bytes", entry.size as u64);
            let ext = {
                let name = &entry.name;
                match name.rfind('.') {
                    Some(i) if i > 0 => name[i..].to_lowercase(),
                    _ => String::new(),
                }
            };
            bump(
                &mut stats,
                &format!("ext:{}", if ext.is_empty() { "(none)" } else { &ext }),
                1,
            );
            let sha = hash_fat_file(&mut vol, entry)?;
            rows.push(obj(vec![
                ("path", Json::Str(entry.path.clone())),
                ("name", Json::Str(entry.name.clone())),
                ("size", int(entry.size as u64)),
                ("sha256", Json::Str(sha)),
                ("created", fat_datetime_iso(entry.created)),
                ("modified", fat_datetime_iso(entry.modified)),
                ("attributes", int(entry.attributes as u64)),
                ("partition", int(part.index as u64)),
                ("fat_type", int(vol.boot.fat_type as u64)),
                ("source", Json::Str(format!("FAT{}", vol.boot.fat_type))),
            ]));
        }
        partitions_summary.push((part.index.to_string(), Json::Obj(stats)));
    }
    let mut summary = obj(vec![
        ("partitions", Json::Obj(partitions_summary)),
        ("files", int(rows.len() as u64)),
        // filled by coverage stage
        ("pe_files_by_header", Json::Null),
    ]);
    if cross_check {
        summary.set("cross_check", mtools_cross_check(image, &parts));
    }
    if let Some(parent) = out_json.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Python: json.dumps(rows, indent=1, ensure_ascii=False)
    std::fs::write(
        out_json,
        Json::Arr(rows.clone()).to_pretty(false, false),
    )
    .map_err(|e| e.to_string())?;
    let summary_path = out_json
        .parent()
        .map(|p| p.join("fat-inventory-summary.json"))
        .unwrap_or_else(|| PathBuf::from("fat-inventory-summary.json"));
    // Python: json.dumps(summary, indent=1, sort_keys=True)
    std::fs::write(&summary_path, summary.to_pretty(true, true))
        .map_err(|e| e.to_string())?;
    Ok((rows, summary))
}

fn which(prog: &str) -> Option<PathBuf> {
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        return if p.exists() { Some(p) } else { None };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(prog);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn mtools_cross_check(
    image: &Path,
    parts: &[crate::fat::MbrPartition],
) -> Json {
    // Optional mtools totals per FAT partition (skipped if absent).
    if which("mdir").is_none() {
        return obj(vec![
            ("status", Json::str("skipped")),
            ("reason", Json::str("mdir not installed")),
        ]);
    }
    let mut out: Vec<(String, Json)> = Vec::new();
    for part in parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        let spec = format!("{}@@{}", image.display(), part.offset_bytes());
        let result = std::process::Command::new("mdir")
            .args(["-i", &spec, "-/", "::/"])
            .output();
        match result {
            Err(exc) => {
                out.push((
                    part.index.to_string(),
                    obj(vec![
                        ("status", Json::str("error")),
                        ("error", Json::Str(exc.to_string())),
                    ]),
                ));
            }
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut files = 0u64;
                let mut total = 0u64;
                for line in stdout.lines() {
                    // re: (\d[\d ]*)\s+files\s+([\d ]+)\s+bytes
                    if let Some((f, t)) = parse_mdir_totals(line) {
                        files = f;
                        total = t;
                    }
                }
                out.push((
                    part.index.to_string(),
                    obj(vec![
                        ("status", Json::str("ok")),
                        ("files", int(files)),
                        ("bytes", int(total)),
                    ]),
                ));
            }
        }
    }
    Json::Obj(out)
}

fn parse_mdir_totals(line: &str) -> Option<(u64, u64)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b' ')
            {
                i += 1;
            }
            // \s+files\s+([\d ]+)\s+bytes — the digit/space run may
            // have absorbed trailing spaces; check the tail.
            let rest = &line[i..];
            if let Some(after_files) = rest.strip_prefix("files") {
                let after_ws = after_files.trim_start();
                let num_end = after_ws
                    .find(|c: char| !(c.is_ascii_digit() || c == ' '))
                    .unwrap_or(after_ws.len());
                let tail = after_ws[num_end..].trim_start();
                if tail.starts_with("bytes") {
                    let files: u64 = line[start..i]
                        .replace(' ', "")
                        .parse()
                        .ok()?;
                    let total: u64 = after_ws[..num_end]
                        .replace(' ', "")
                        .parse()
                        .ok()?;
                    return Some((files, total));
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn stage_extract(
    image: &Path,
    workdir: &Path,
    cross_check: bool,
) -> Result<Json, String> {
    let (_rows, summary) = build_fat_inventory(
        image,
        &workdir.join("fat-inventory.json"),
        cross_check,
    )?;
    let mut out = obj(vec![
        ("stage", Json::str("extract")),
        (
            "fat_inventory",
            Json::Str(
                workdir
                    .join("fat-inventory.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ),
        (
            "files",
            summary.get("files").cloned().unwrap_or(Json::Null),
        ),
        (
            "partitions",
            summary.get("partitions").cloned().unwrap_or(Json::Null),
        ),
        (
            "cross_check",
            summary.get("cross_check").cloned().unwrap_or(Json::Null),
        ),
    ]);
    if summary.get("coverage_mode").and_then(|v| v.as_str()) == Some("partial")
    {
        // Degraded input: label the empty inventory as partial.
        // (Only present when degraded, so the eMMC extract.json is
        // byte-identical.)
        out.set("coverage_mode", Json::str("partial"));
        out.set(
            "not_examined",
            summary.get("not_examined").cloned().unwrap_or(Json::Null),
        );
    }
    write_json(&workdir.join("extract.json"), &out)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// stage: infer
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
pub struct InferStageOptions {
    pub inference_path: Option<String>,
    pub no_infer: bool,
    pub limit_modules: i64,
    pub cache_dir: Option<String>,
    pub qemu_pass_evidence: Option<String>,
    pub apply_qemu_pass: bool,
    pub retdec_argc_path: Option<String>,
    pub ghidra_argc_path: Option<String>,
    pub internal_retdec: bool,
    pub internal_ghidra: bool,
    pub qemu_arity_evidence: Option<String>,
    pub qemu_strong_proof_path: Option<String>,
    pub qemu_split_adjudication_path: Option<String>,
    // infer-subcommand-only lanes
    pub dynamic_registration_evidence: Option<String>,
    pub apply_dynamic_registration: bool,
    pub apply_wrapper_forward_argc: bool,
    pub apply_zeroarg_twin: bool,
    pub loso_mask: crate::loso::Mask,
}

pub fn stage_infer(
    image: &Path,
    workdir: &Path,
    opts: &InferStageOptions,
) -> Result<Json, String> {
    // Run fresh inference, or record an explicit override / stub.
    //
    // Fresh mode applies the QEMU-pass promotion by default (round 4
    // wiring: the Batch 1 / 1b measured-QEMU evidence, or
    // `qemu_pass_evidence` when given); `--no-qemu-pass` disables it
    // for a control run.  `qemu_strong_proof_path` enables the
    // round-17 none lane; omit it to skip that lane.
    // `qemu_split_adjudication_path` enables the round-18 live split
    // pass; omit it to skip that pass.
    if opts.no_infer {
        if opts.limit_modules != 0 {
            eprintln!(
                "warning: --limit-modules is ignored in stub mode \
                 (--no-infer: every export resolves unknown)"
            );
        }
        let summary = obj(vec![
            ("stage", Json::str("infer")),
            ("mode", Json::str("stub")),
            ("inference", Json::Null),
            ("note", Json::str("stub mode: every export resolves unknown")),
        ]);
        write_json(&workdir.join("infer.json"), &summary)?;
        return Ok(summary);
    }
    if let Some(inference_path) = &opts.inference_path {
        if opts.limit_modules != 0 {
            eprintln!(
                "warning: --limit-modules is ignored with a precomputed \
                 --inference file (the file is used as-is)"
            );
        }
        let p = Path::new(inference_path);
        if !p.exists() {
            return Err(format!("inference file {inference_path} does not exist"));
        }
        let summary = obj(vec![
            ("stage", Json::str("infer")),
            ("mode", Json::str("precomputed")),
            ("inference", Json::Str(inference_path.clone())),
            ("sha256", Json::Str(sha256_file(inference_path)?)),
        ]);
        write_json(&workdir.join("infer.json"), &summary)?;
        return Ok(summary);
    }
    let out_dir = workdir.join("inference");
    let cache = opts
        .cache_dir
        .clone()
        .unwrap_or_else(|| out_dir.join("cache").to_string_lossy().into_owned());
    let mut infer_opts = InferOptions::new(
        &image.to_string_lossy(),
        &out_dir.to_string_lossy(),
    );
    infer_opts.cache_dir = Some(cache);
    infer_opts.limit_modules = opts.limit_modules.max(0) as usize;
    infer_opts.qemu_pass_evidence = opts.qemu_pass_evidence.clone();
    infer_opts.apply_qemu_pass = opts.apply_qemu_pass;
    infer_opts.retdec_argc_path = opts.retdec_argc_path.clone();
    infer_opts.ghidra_argc_path = opts.ghidra_argc_path.clone();
    infer_opts.internal_retdec = opts.internal_retdec;
    infer_opts.internal_ghidra = opts.internal_ghidra;
    infer_opts.qemu_arity_evidence = opts.qemu_arity_evidence.clone();
    infer_opts.qemu_strong_proof_path = opts.qemu_strong_proof_path.clone();
    infer_opts.qemu_split_adjudication_path =
        opts.qemu_split_adjudication_path.clone();
    infer_opts.dynamic_registration_evidence =
        opts.dynamic_registration_evidence.clone();
    infer_opts.apply_dynamic_registration = opts.apply_dynamic_registration;
    infer_opts.apply_wrapper_forward_argc = opts.apply_wrapper_forward_argc;
    infer_opts.apply_zeroarg_twin = opts.apply_zeroarg_twin;
    infer_opts.loso_mask = opts.loso_mask.clone();
    let mut progress = |s: &str| {
        println!("  infer: {s}");
        use std::io::Write;
        let _ = std::io::stdout().flush();
    };
    let (_results, inf_summary) = run_inference(&infer_opts, &mut progress)?;
    let mut summary = obj(vec![
        ("stage", Json::str("infer")),
        ("mode", Json::str("fresh")),
        (
            "inference",
            Json::Str(
                out_dir
                    .join("inference.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ),
    ]);
    for (k, v) in inf_summary.fields() {
        summary.set(k, v.clone());
    }
    write_json(&workdir.join("infer.json"), &summary)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// stage: coverage
// ---------------------------------------------------------------------------

pub fn stage_coverage(
    image: &Path,
    workdir: &Path,
    fat_inventory_path: Option<&str>,
) -> Result<Json, String> {
    let mut progress = |s: &str| {
        println!("  coverage: {s}");
        use std::io::Write;
        let _ = std::io::stdout().flush();
    };
    let inv = build_exhaustive_inventory(
        &image.to_string_lossy(),
        fat_inventory_path,
        &mut progress,
    )?;
    let cov_dir = workdir.join("coverage");
    std::fs::create_dir_all(&cov_dir).map_err(|e| e.to_string())?;
    write_json(&cov_dir.join("coverage.json"), &inv)?;
    write_json(
        &cov_dir.join("boot-blob.json"),
        inv.get("boot_blob").unwrap_or(&Json::Null),
    )?;
    write_json(
        &cov_dir.join("rom-files.json"),
        inv.get("rom_files").unwrap_or(&Json::Null),
    )?;
    write_json(
        &cov_dir.join("exe-modules.json"),
        inv.get("exe_modules").unwrap_or(&Json::Null),
    )?;
    let nand_pe = inv
        .get("fat_scan")
        .and_then(|f| f.get("pe_files"))
        .cloned()
        .unwrap_or(Json::Null);
    write_json(&cov_dir.join("nand-pe.json"), &nand_pe)?;
    write_json(
        &cov_dir.join("diag-nk-search.json"),
        inv.get("diag_nk_search").unwrap_or(&Json::Null),
    )?;
    let mut summary = obj(vec![
        ("stage", Json::str("coverage")),
        (
            "coverage",
            Json::Str(
                cov_dir
                    .join("coverage.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ),
        ("counts", inv.get("counts").cloned().unwrap_or(Json::Null)),
        (
            "diag_nk_found",
            inv.get("diag_nk_search")
                .and_then(|d| d.get("diagnostic_nk_found"))
                .cloned()
                .unwrap_or(Json::Null),
        ),
    ]);
    if inv.get("coverage_mode").and_then(|v| v.as_str()) == Some("partial") {
        // Degraded input: label the partial inventory as partial.
        // (Only present when degraded, so the eMMC
        // coverage-summary.json is byte-identical.)
        summary.set("coverage_mode", Json::str("partial"));
        summary.set(
            "not_examined",
            inv.get("not_examined").cloned().unwrap_or(Json::Null),
        );
    }
    write_json(&workdir.join("coverage-summary.json"), &summary)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// stage: generate
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn stage_generate(
    image: &Path,
    kit_dir: &Path,
    workdir: &Path,
    fat_inventory: Option<&str>,
    inference: Option<&str>,
    convention: &str,
    screen: &str,
    nand_evidence: Option<&str>,
    retired_conflicts: Option<&str>,
    content_data_ext: &[String],
    loso_calibration: Option<crate::loso::CalibrationInput>,
) -> Result<Json, String> {
    let opts = AnalyzeOptions {
        fat_inventory_path: fat_inventory.map(|s| s.to_string()),
        inference_path: inference.map(|s| s.to_string()),
        screen: screen.to_string(),
        nand_evidence_path: nand_evidence.map(|s| s.to_string()),
        retired_conflicts_path: retired_conflicts.map(|s| s.to_string()),
        content_data_extensions: content_data_ext.to_vec(),
        loso_calibration,
    };
    let stats = generate_kit(
        &image.to_string_lossy(),
        &kit_dir.to_string_lossy(),
        &opts,
        convention,
    )?;
    let mut summary = obj(vec![
        ("stage", Json::str("generate")),
        ("kit", Json::Str(kit_dir.to_string_lossy().into_owned())),
    ]);
    for (k, v) in stats.fields() {
        summary.set(k, v.clone());
    }
    write_json(&workdir.join("generate.json"), &summary)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// stage: verify
// ---------------------------------------------------------------------------

pub fn stage_verify(
    kit_dir: &Path,
    workdir: &Path,
    clang: &str,
    old_kit: Option<&str>,
) -> Result<Json, String> {
    // Python: FileNotFoundError (clang absent) -> status skipped,
    // never a pass.  The Rust verify_kit resolves clang fallbacks
    // itself; when no clang exists at all it reports the header
    // check as a failure entry — detect that case here to keep the
    // skipped semantics.
    let clang_available = which(clang).is_some()
        || (clang == "clang-18"
            && (which("clang").is_some()
                || (14..=30).any(|n| which(&format!("clang-{n}")).is_some())));
    let summary = if !clang_available {
        obj(vec![
            ("stage", Json::str("verify")),
            ("status", Json::str("skipped")),
            (
                "reason",
                Json::Str(format!("external tool missing: {clang}")),
            ),
            ("failures", Json::Arr(Vec::new())),
        ])
    } else {
        let (passed, failures) =
            verify_kit(&kit_dir.to_string_lossy(), old_kit, clang);
        obj(vec![
            ("stage", Json::str("verify")),
            (
                "status",
                Json::str(if passed { "pass" } else { "fail" }),
            ),
            (
                "failures",
                Json::Arr(failures.into_iter().map(Json::Str).collect()),
            ),
        ])
    };
    write_json(&workdir.join("verify.json"), &summary)?;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// pipeline driver
// ---------------------------------------------------------------------------

fn resolve_stages(
    only: Option<&str>,
    from_stage: Option<&str>,
) -> Result<Vec<&'static str>, String> {
    if let Some(only) = only {
        let wanted: Vec<&str> = only
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let bad: Vec<&str> = wanted
            .iter()
            .copied()
            .filter(|s| !STAGES.contains(s))
            .collect();
        if !bad.is_empty() {
            return Err(format!(
                "unknown stage(s): {bad:?}; stages are {STAGES:?}"
            ));
        }
        return Ok(STAGES
            .iter()
            .copied()
            .filter(|s| wanted.contains(s))
            .collect());
    }
    if let Some(from_stage) = from_stage {
        match STAGES.iter().position(|s| *s == from_stage) {
            Some(i) => return Ok(STAGES[i..].to_vec()),
            None => {
                return Err(format!(
                    "unknown stage: {from_stage}; stages are {STAGES:?}"
                ))
            }
        }
    }
    Ok(STAGES.to_vec())
}

fn need(workdir: &Path, name: &str, stage: &str) -> Result<PathBuf, String> {
    let p = workdir.join(name);
    if !p.exists() {
        return Err(format!(
            "cannot resume at/after '{stage}': missing intermediate {} \
             — run the earlier stages first or drop --from/--only",
            p.display()
        ));
    }
    Ok(p)
}

#[derive(Clone)]
pub struct PipelineOptions {
    pub only: Option<String>,
    pub from_stage: Option<String>,
    pub inference: Option<String>,
    pub no_infer: bool,
    pub convention: String,
    pub screen: String,
    pub nand_evidence: Option<String>,
    pub retired_conflicts: Option<String>,
    pub fat_inventory: Option<String>,
    pub limit_modules: i64,
    pub cache_dir: Option<String>,
    pub cross_check: bool,
    pub skip_verify: bool,
    pub clang: String,
    pub old_kit: Option<String>,
    pub workdir: Option<PathBuf>,
    pub content_data_ext: Vec<String>,
    pub qemu_pass_evidence: Option<String>,
    pub apply_qemu_pass: bool,
    pub retdec_argc_path: Option<String>,
    pub ghidra_argc_path: Option<String>,
    pub internal_retdec: bool,
    pub internal_ghidra: bool,
    pub qemu_arity_evidence: Option<String>,
    pub qemu_strong_proof_path: Option<String>,
    pub qemu_split_adjudication_path: Option<String>,
    pub loso_mask: crate::loso::Mask,
    /// Measure LOSO calibration (masked inference reruns) and
    /// display held-out violation rates in the kit.  Opt-in:
    /// it roughly doubles-to-triples wall time for a display
    /// annotation and never changes the shipped signatures.
    pub loso_calibration: bool,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        PipelineOptions {
            only: None,
            from_stage: None,
            inference: None,
            no_infer: false,
            convention: DEFAULT_CONVENTION.to_string(),
            screen: "unknown".to_string(),
            nand_evidence: None,
            retired_conflicts: None,
            fat_inventory: None,
            limit_modules: 0,
            cache_dir: None,
            cross_check: false,
            skip_verify: false,
            clang: "clang-18".to_string(),
            old_kit: None,
            workdir: None,
            content_data_ext: Vec::new(),
            qemu_pass_evidence: None,
            apply_qemu_pass: true,
            retdec_argc_path: None,
            ghidra_argc_path: None,
            internal_retdec: true,
            internal_ghidra: true,
            qemu_arity_evidence: None,
            qemu_strong_proof_path: None,
            qemu_split_adjudication_path: None,
            loso_mask: crate::loso::Mask::new(),
            loso_calibration: false,
        }
    }
}

/// Run the selected stages; returns the run manifest.
pub fn run_pipeline(
    image: &Path,
    out: &Path,
    opts: &PipelineOptions,
) -> Result<Json, String> {
    let mut stages = resolve_stages(
        opts.only.as_deref(),
        opts.from_stage.as_deref(),
    )?;
    if opts.skip_verify {
        stages.retain(|s| *s != "verify");
    }
    let work = opts
        .workdir
        .clone()
        .unwrap_or_else(|| out.join("intermediates"));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let kit_dir = out.join("kit");
    let mut manifest = obj(vec![
        ("tool", Json::str(TOOL_VERSION)),
        ("started", Json::Str(utcnow())),
        ("image", Json::Str(image.to_string_lossy().into_owned())),
        ("out", Json::Str(out.to_string_lossy().into_owned())),
        (
            "stages_requested",
            Json::Arr(stages.iter().map(|s| Json::str(s)).collect()),
        ),
        ("stages", Json::Obj(Vec::new())),
    ]);
    // Resume: keep the earlier stages of a previous run in the
    // manifest instead of overwriting the record with only the
    // resumed stages.
    let old_manifest_path = out.join("run-manifest.json");
    let old_manifest = if old_manifest_path.exists()
        && (opts.only.is_some() || opts.from_stage.is_some())
    {
        load_json(&old_manifest_path).ok()
    } else {
        None
    };
    if let Some(old) = &old_manifest {
        if let Some(old_stages) = old.get("stages") {
            if matches!(old_stages, Json::Obj(_)) {
                manifest.set("stages", old_stages.clone());
                if let Some(started) = old.get("started") {
                    manifest.set("started", started.clone());
                }
                manifest.set("resumed", Json::Str(utcnow()));
            }
        }
    }
    let mut fat_inv: Option<String> = opts.fat_inventory.clone();
    let mut inference_file: Option<String> = opts.inference.clone();
    // A stage only demands the intermediates it actually consumes:
    // parse.json is audit output (no stage reads it); the FAT
    // inventory is needed only by coverage/generate; a saved
    // inference is needed only by generate.  Demanding all of them
    // for every --only/--from run made single-stage runs fail —
    // e.g. `--only parse` failed AFTER doing the parse, and
    // `--only verify` demanded parse/extract/infer intermediates
    // the verify stage never reads.
    let needs_fat = stages.contains(&"coverage") || stages.contains(&"generate");
    let needs_infer = stages.contains(&"generate");

    let mut set_stage = |manifest: &mut Json, name: &str, value: Json| {
        if let Some(stages_obj) = manifest.get_mut("stages") {
            stages_obj.set(name, value);
        }
    };

    if stages.contains(&"parse") {
        let summary = stage_parse(image, &work)?;
        println!(
            "parse: model='{}' modules={} rom_files={}",
            summary.get("model").and_then(|v| v.as_str()).unwrap_or(""),
            summary
                .get("rom_modules")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            summary
                .get("rom_files")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
        );
        set_stage(&mut manifest, "parse", summary);
    }
    // parse.json is audit output; no later stage reads it, so a
    // --only/--from run is not required to have it.

    if stages.contains(&"extract") {
        let summary = stage_extract(image, &work, opts.cross_check)?;
        fat_inv = Some(
            work.join("fat-inventory.json")
                .to_string_lossy()
                .into_owned(),
        );
        println!(
            "extract: {} FAT files inventoried",
            summary.get("files").and_then(|v| v.as_i64()).unwrap_or(0)
        );
        set_stage(&mut manifest, "extract", summary);
    } else if fat_inv.is_none() && needs_fat {
        // The FAT inventory is only consumed by coverage/generate; a
        // run that selects neither (e.g. --only parse) must not fail
        // for want of it.
        fat_inv = Some(
            need(&work, "fat-inventory.json", "extract")?
                .to_string_lossy()
                .into_owned(),
        );
    }

    if stages.contains(&"infer") {
        let infer_opts = InferStageOptions {
            inference_path: inference_file.clone(),
            no_infer: opts.no_infer,
            limit_modules: opts.limit_modules,
            cache_dir: opts.cache_dir.clone(),
            qemu_pass_evidence: opts.qemu_pass_evidence.clone(),
            apply_qemu_pass: opts.apply_qemu_pass,
            retdec_argc_path: opts.retdec_argc_path.clone(),
            ghidra_argc_path: opts.ghidra_argc_path.clone(),
            internal_retdec: opts.internal_retdec,
            internal_ghidra: opts.internal_ghidra,
            qemu_arity_evidence: opts.qemu_arity_evidence.clone(),
            qemu_strong_proof_path: opts.qemu_strong_proof_path.clone(),
            qemu_split_adjudication_path: opts
                .qemu_split_adjudication_path
                .clone(),
            dynamic_registration_evidence: None,
            apply_dynamic_registration: true,
            apply_wrapper_forward_argc: true,
            apply_zeroarg_twin: true,
            loso_mask: opts.loso_mask.clone(),
        };
        let summary = stage_infer(image, &work, &infer_opts)?;
        let mode = summary
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if mode == "fresh" || mode == "precomputed" {
            inference_file = summary
                .get("inference")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        } else {
            inference_file = None;
        }
        println!("infer: mode={mode}");
        set_stage(&mut manifest, "infer", summary);
    } else if inference_file.is_none() && needs_infer {
        // infer.json is only consumed by generate; a run that does
        // not generate (e.g. --only parse) must not fail for want
        // of it.
        let inf = load_json(&need(&work, "infer.json", "infer")?)?;
        let mode = inf.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        if mode == "fresh" || mode == "precomputed" {
            inference_file = inf
                .get("inference")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
    }

    if stages.contains(&"coverage") {
        let summary =
            stage_coverage(image, &work, fat_inv.as_deref())?;
        println!(
            "coverage: {}",
            summary
                .get("counts")
                .map(|c| py_dict_repr(c))
                .unwrap_or_default()
        );
        set_stage(&mut manifest, "coverage", summary);
    }

    // LOSO calibration (opt-in, display only): rerun inference
    // with callsites / demangle masked, under the same options
    // as the shipped inference, sequentially and sharing its
    // cache.  Labels are stratified by the kit's argc axis at
    // generation time; masked results never feed back into
    // the shipped inference.
    let loso_calibration_input: Option<crate::loso::CalibrationInput> =
        if opts.loso_calibration {
            if !stages.contains(&"infer") || !stages.contains(&"generate") {
                return Err(
                    "analyze: --loso-calibration needs the infer and generate stages in this run (masked inferences must match the shipped inference configuration)"
                        .into(),
                );
            }
            if opts.no_infer || opts.inference.is_some() {
                return Err(
                    "analyze: --loso-calibration conflicts with --no-infer/--inference (it measures this run's fresh inference)"
                        .into(),
                );
            }
            if !opts.loso_mask.is_empty() {
                return Err(
                    "analyze: --loso-calibration conflicts with --loso-mask (the shipped inference must be unmasked)"
                        .into(),
                );
            }
            let cache = opts.cache_dir.clone().unwrap_or_else(|| {
                work.join("inference")
                    .join("cache")
                    .to_string_lossy()
                    .into_owned()
            });
            let mut input = crate::loso::CalibrationInput::default();
            for source in ["callsites", "demangle"] {
                let sub = work.join(format!("loso-{source}"));
                std::fs::create_dir_all(&sub)
                    .map_err(|e| e.to_string())?;
                let masked_opts = InferStageOptions {
                    inference_path: None,
                    no_infer: false,
                    limit_modules: opts.limit_modules,
                    cache_dir: Some(cache.clone()),
                    qemu_pass_evidence: opts.qemu_pass_evidence.clone(),
                    apply_qemu_pass: opts.apply_qemu_pass,
                    retdec_argc_path: opts.retdec_argc_path.clone(),
                    ghidra_argc_path: opts.ghidra_argc_path.clone(),
                    internal_retdec: opts.internal_retdec,
                    internal_ghidra: opts.internal_ghidra,
                    qemu_arity_evidence: opts.qemu_arity_evidence.clone(),
                    qemu_strong_proof_path: opts
                        .qemu_strong_proof_path
                        .clone(),
                    qemu_split_adjudication_path: opts
                        .qemu_split_adjudication_path
                        .clone(),
                    dynamic_registration_evidence: None,
                    apply_dynamic_registration: true,
                    apply_wrapper_forward_argc: true,
                    apply_zeroarg_twin: true,
                    loso_mask: crate::loso::parse_mask(source)?,
                };
                let started = std::time::Instant::now();
                let summary = stage_infer(image, &sub, &masked_opts)?;
                let elapsed_ms = started.elapsed().as_millis() as i64;
                let masked_inference = load_json(&PathBuf::from(
                    summary
                        .get("inference")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                ))?;
                let claims = load_json(
                    &sub.join("inference").join("loso-claims.json"),
                )?;
                let extraction = crate::loso::calibration_labels(
                    source,
                    &masked_inference,
                    &claims,
                );
                println!(
                    "loso-calibration: {source} masked infer {}ms, {} labels ({} raw claim rows, {} unresolved)",
                    elapsed_ms,
                    extraction.labels.len(),
                    extraction.accounting.raw_claim_rows,
                    extraction
                        .accounting
                        .unresolved
                        .iter()
                        .map(|(_, c)| *c)
                        .sum::<i64>()
                );
                input.labels.extend(extraction.labels);
                input
                    .accounting
                    .push((source.to_string(), extraction.accounting));
                input.elapsed_ms.push((source.to_string(), elapsed_ms));
            }
            Some(input)
        } else {
            None
        };

    if stages.contains(&"generate") {
        let summary = stage_generate(
            image,
            &kit_dir,
            &work,
            fat_inv.as_deref(),
            inference_file.as_deref(),
            &opts.convention,
            &opts.screen,
            opts.nand_evidence.as_deref(),
            opts.retired_conflicts.as_deref(),
            &opts.content_data_ext,
            loso_calibration_input,
        )?;
        println!("generate: kit in {}", kit_dir.display());
        set_stage(&mut manifest, "generate", summary);
    }

    if stages.contains(&"verify") {
        let summary = stage_verify(
            &kit_dir,
            &work,
            &opts.clang,
            opts.old_kit.as_deref(),
        )?;
        println!(
            "verify: {}",
            summary.get("status").and_then(|v| v.as_str()).unwrap_or("")
        );
        set_stage(&mut manifest, "verify", summary);
    }

    manifest.set("finished", Json::Str(utcnow()));
    write_json(&out.join("run-manifest.json"), &manifest)?;
    Ok(manifest)
}

/// Python `str(dict)` for the coverage counts print.
fn py_dict_repr(v: &Json) -> String {
    match v {
        Json::Obj(fields) => {
            let items: Vec<String> = fields
                .iter()
                .map(|(k, val)| format!("'{k}': {}", py_dict_repr(val)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
        Json::Arr(items) => {
            let items: Vec<String> =
                items.iter().map(py_dict_repr).collect();
            format!("[{}]", items.join(", "))
        }
        Json::Str(s) => format!("'{s}'"),
        Json::Bool(b) => if *b { "True" } else { "False" }.into(),
        Json::Null => "None".into(),
        Json::Num(n) => n.clone(),
    }
}

// ---------------------------------------------------------------------------
// argument parsing (argparse-compatible surface)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Args {
    positionals: Vec<String>,
    /// flag name -> values in order (None = boolean flag present)
    flags: BTreeMap<String, Vec<Option<String>>>,
}

impl Args {
    fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .and_then(|v| v.as_deref())
    }
    fn get_all(&self, name: &str) -> Vec<String> {
        self.flags
            .get(name)
            .map(|v| {
                v.iter()
                    .filter_map(|x| x.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }
}

struct FlagSpec {
    name: &'static str,
    takes_value: bool,
    default: Option<&'static str>,
}

const fn flag(name: &'static str) -> FlagSpec {
    FlagSpec { name, takes_value: true, default: None }
}
const fn flag_default(name: &'static str, default: &'static str) -> FlagSpec {
    FlagSpec {
        name,
        takes_value: true,
        default: Some(default),
    }
}
const fn bool_flag(name: &'static str) -> FlagSpec {
    FlagSpec { name, takes_value: false, default: None }
}

/// The flags shared by `analyze` (Python `_common_args`).
fn common_flag_specs() -> Vec<FlagSpec> {
    vec![
        flag("out"),
        flag("work-dir"),
        flag("inference"),
        bool_flag("no-infer"),
        flag_default("convention", DEFAULT_CONVENTION),
        flag_default("screen", "unknown"),
        flag("content-data-ext"),
        flag("nand-evidence"),
        flag("retired-conflicts"),
        flag("fat-inventory"),
        flag_default("limit-modules", "0"),
        flag("qemu-pass-evidence"),
        flag("qemu-strong-proof"),
        flag("qemu-split-adjudication"),
        flag("qemu-arity-evidence"),
        flag("retdec-argc"),
        flag("ghidra-argc"),
        bool_flag("no-internal-retdec"),
        bool_flag("no-internal-ghidra"),
        bool_flag("no-qemu-pass"),
        flag("loso-mask"),
        flag("cache"),
        bool_flag("cross-check"),
        bool_flag("skip-verify"),
        flag_default("clang", "clang-18"),
        flag("old-kit"),
    ]
}

fn parse_args(
    argv: &[String],
    specs: &[FlagSpec],
    prog: &str,
) -> Result<Args, String> {
    let mut args = Args::default();
    for spec in specs {
        if let Some(default) = spec.default {
            args.flags
                .insert(spec.name.to_string(), vec![Some(default.to_string())]);
        }
    }
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            // argparse allow_abbrev: unique prefix match.
            let spec = specs.iter().find(|s| s.name == name).or_else(|| {
                let matches: Vec<&FlagSpec> = specs
                    .iter()
                    .filter(|s| s.name.starts_with(name))
                    .collect();
                if matches.len() == 1 {
                    Some(matches[0])
                } else {
                    None
                }
            });
            let spec = match spec {
                Some(s) => s,
                None => {
                    return Err(format!(
                        "{prog}: error: unrecognized arguments: --{name}"
                    ))
                }
            };
            if spec.takes_value {
                let value = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match argv.get(i) {
                            Some(v) => v.clone(),
                            None => {
                                return Err(format!(
                                    "{prog}: error: argument --{}: \
                                     expected one argument",
                                    spec.name
                                ))
                            }
                        }
                    }
                };
                args.flags
                    .entry(spec.name.to_string())
                    .or_default()
                    .push(Some(value));
            } else {
                if inline.is_some() {
                    return Err(format!(
                        "{prog}: error: argument --{}: ignored explicit \
                         argument",
                        spec.name
                    ));
                }
                args.flags
                    .entry(spec.name.to_string())
                    .or_default()
                    .push(None);
            }
        } else if arg == "-h" || arg == "--help" {
            return Err(HELP_SENTINEL.to_string());
        } else {
            args.positionals.push(arg.clone());
        }
        i += 1;
    }
    Ok(args)
}

const HELP_SENTINEL: &str = "\u{1}help";

fn usage(command: Option<&str>) -> String {
    match command {
        None => "usage: wince-analyzer [-h] \
                 {analyze,extract,infer,generate,verify,coverage,info,\
                 strip-nand} ...\n\nWindows CE Firmware / ROM Analyzer: \
                 image -> per-device SDK kit, in one command."
            .to_string(),
        Some(cmd) => format!("usage: wince-analyzer {cmd} [-h] ..."),
    }
}

fn require_positional(
    args: &Args,
    prog: &str,
    name: &str,
) -> Result<String, String> {
    args.positionals.first().cloned().ok_or_else(|| {
        format!("{prog}: error: the following arguments are required: {name}")
    })
}

fn require_out(args: &Args, prog: &str) -> Result<String, String> {
    args.get("out").map(|s| s.to_string()).ok_or_else(|| {
        format!("{prog}: error: the following arguments are required: --out")
    })
}

fn parse_limit(args: &Args, prog: &str) -> Result<i64, String> {
    let text = args.get("limit-modules").unwrap_or("0");
    text.parse::<i64>().map_err(|_| {
        format!(
            "{prog}: error: argument --limit-modules: invalid int value: \
             '{text}'"
        )
    })
}

fn check_convention(args: &Args, prog: &str) -> Result<String, String> {
    let convention = args
        .get("convention")
        .unwrap_or(DEFAULT_CONVENTION)
        .to_string();
    if !CONVENTIONS.contains(&convention.as_str()) {
        return Err(format!(
            "{prog}: error: argument --convention: invalid choice: \
             '{convention}' (choose from {})",
            CONVENTIONS
                .iter()
                .map(|c| format!("'{c}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(convention)
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

/// CLI entry point.  `argv` excludes the program name.  Returns the
/// process exit code.
pub fn main(argv: &[String]) -> i32 {
    let command = match argv.first() {
        Some(c) => c.as_str(),
        None => {
            eprintln!("{}", usage(None));
            eprintln!(
                "wince-analyzer: error: the following arguments are \
                 required: command"
            );
            return 2;
        }
    };
    if command == "-h" || command == "--help" {
        println!("{}", usage(None));
        return 0;
    }
    let rest = &argv[1..];
    match command {
        "analyze" => cmd_analyze(rest),
        "extract" => cmd_extract(rest),
        "infer" => cmd_infer(rest),
        "generate" => cmd_generate(rest),
        "verify" => cmd_verify(rest),
        "coverage" => cmd_coverage(rest),
        "info" => cmd_info(rest),
        "strip-nand" => cmd_strip_nand(rest),
        other => {
            eprintln!("{}", usage(None));
            eprintln!(
                "wince-analyzer: error: argument command: invalid choice: \
                 '{other}' (choose from 'analyze', 'extract', 'infer', \
                 'generate', 'verify', 'coverage', 'info', 'strip-nand')"
            );
            2
        }
    }
}

fn parse_or_exit(
    rest: &[String],
    specs: &[FlagSpec],
    prog: &str,
) -> Result<Args, i32> {
    match parse_args(rest, specs, prog) {
        Ok(args) => Ok(args),
        Err(e) if e == HELP_SENTINEL => {
            println!("{}", usage(Some(prog.rsplit(' ').next().unwrap_or(prog))));
            Err(0)
        }
        Err(e) => {
            eprintln!("{e}");
            Err(2)
        }
    }
}

fn cmd_analyze(rest: &[String]) -> i32 {
    let prog = "wince-analyzer analyze";
    let mut specs = common_flag_specs();
    specs.push(flag("only"));
    specs.push(flag("from"));
    specs.push(bool_flag("loso-calibration"));
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = PathBuf::from(require_positional(&args, prog, "image")?);
        let out = PathBuf::from(require_out(&args, prog)?);
        let convention = check_convention(&args, prog)?;
        let limit_modules = parse_limit(&args, prog)?;
        // Fail fast, before any stage runs: a bad path, a
        // contradictory flag pair, or a malformed optional file
        // must not cost a parse+extract run to discover.
        check_image(&image, "analyze")?;
        check_out_dir(&out, "analyze")?;
        if let Some(work_dir) = args.get("work-dir") {
            check_out_dir(Path::new(work_dir), "analyze")?;
        }
        if args.get("only").is_some() && args.get("from").is_some() {
            return Err(
                "analyze: --only and --from conflict — use one: --only \
                 runs selected stages, --from resumes from a stage"
                    .into(),
            );
        }
        if args.has("loso-calibration")
            && (args.has("no-infer")
                || args.get("inference").is_some()
                || args.get("loso-mask").is_some())
        {
            return Err(
                "analyze: --loso-calibration conflicts with --no-infer/--inference/--loso-mask (it measures this run's fresh unmasked inference)"
                    .into(),
            );
        }
        if args.has("no-infer") && args.get("inference").is_some() {
            return Err(
                "analyze: --no-infer and --inference conflict — stub \
                 mode uses no inference file; drop one of them"
                    .into(),
            );
        }
        check_limit(limit_modules, "analyze")?;
        validate_common_inputs(
            "analyze",
            args.get("inference"),
            args.get("fat-inventory"),
            args.get("retired-conflicts"),
            args.get("screen"),
        )?;
        if let Some(p) = args.get("qemu-pass-evidence") {
            check_file_arg(
                p,
                "--qemu-pass-evidence",
                "analyze",
                "pass the measured-QEMU evidence file, or omit \
                 --qemu-pass-evidence to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("qemu-strong-proof") {
            check_file_arg(
                p,
                "--qemu-strong-proof",
                "analyze",
                "pass the measured-QEMU strong-proof file, or omit \
                 --qemu-strong-proof to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("qemu-split-adjudication") {
            check_file_arg(
                p,
                "--qemu-split-adjudication",
                "analyze",
                "pass the measured-QEMU split-adjudication file, or \
                 omit --qemu-split-adjudication to skip the round-18 \
                 live split pass",
            )?;
        }
        if let Some(p) = args.get("qemu-arity-evidence") {
            check_file_arg(
                p,
                "--qemu-arity-evidence",
                "analyze",
                "pass the measured-arity evidence file, or omit \
                 --qemu-arity-evidence to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("retdec-argc") {
            check_file_arg(
                p,
                "--retdec-argc",
                "analyze",
                "pass the RetDec batch output (retdec-argc.json) for \
                 this image, or omit --retdec-argc to skip the RetDec \
                 layer",
            )?;
        }
        if let Some(p) = args.get("ghidra-argc") {
            check_file_arg(
                p,
                "--ghidra-argc",
                "analyze",
                "pass the Ghidra analyser output \
                 (ghidra-analyzer.json) for this image, or omit \
                 --ghidra-argc to skip the Ghidra layer",
            )?;
        }
        if args.has("no-qemu-pass") && args.get("qemu-pass-evidence").is_some()
        {
            return Err(
                "analyze: --no-qemu-pass and --qemu-pass-evidence \
                 conflict — drop one of them"
                    .into(),
            );
        }
        if args.has("no-qemu-pass") && args.get("qemu-strong-proof").is_some()
        {
            return Err(
                "analyze: --no-qemu-pass and --qemu-strong-proof \
                 conflict — drop one of them"
                    .into(),
            );
        }
        let stages = resolve_stages(args.get("only"), args.get("from"))?;
        if args.has("skip-verify") && stages == ["verify"] {
            return Err(
                "analyze: --only verify with --skip-verify runs no \
                 stages — drop --skip-verify or pick another stage"
                    .into(),
            );
        }
        let opts = PipelineOptions {
            only: args.get("only").map(|s| s.to_string()),
            from_stage: args.get("from").map(|s| s.to_string()),
            inference: args.get("inference").map(|s| s.to_string()),
            no_infer: args.has("no-infer"),
            convention,
            screen: args.get("screen").unwrap_or("unknown").to_string(),
            nand_evidence: args.get("nand-evidence").map(|s| s.to_string()),
            retired_conflicts: args
                .get("retired-conflicts")
                .map(|s| s.to_string()),
            fat_inventory: args.get("fat-inventory").map(|s| s.to_string()),
            limit_modules,
            cache_dir: args.get("cache").map(|s| s.to_string()),
            cross_check: args.has("cross-check"),
            skip_verify: args.has("skip-verify"),
            clang: args.get("clang").unwrap_or("clang-18").to_string(),
            old_kit: args.get("old-kit").map(|s| s.to_string()),
            workdir: args.get("work-dir").map(PathBuf::from),
            content_data_ext: args.get_all("content-data-ext"),
            qemu_pass_evidence: args
                .get("qemu-pass-evidence")
                .map(|s| s.to_string()),
            apply_qemu_pass: !args.has("no-qemu-pass"),
            retdec_argc_path: args.get("retdec-argc").map(|s| s.to_string()),
            ghidra_argc_path: args.get("ghidra-argc").map(|s| s.to_string()),
            internal_retdec: !args.has("no-internal-retdec"),
            internal_ghidra: !args.has("no-internal-ghidra"),
            qemu_arity_evidence: args
                .get("qemu-arity-evidence")
                .map(|s| s.to_string()),
            qemu_strong_proof_path: args
                .get("qemu-strong-proof")
                .map(|s| s.to_string()),
            qemu_split_adjudication_path: args
                .get("qemu-split-adjudication")
                .map(|s| s.to_string()),
            loso_mask: match args.get("loso-mask") {
                Some(text) => crate::loso::parse_mask(text)?,
                None => crate::loso::Mask::new(),
            },
            loso_calibration: args.has("loso-calibration"),
        };
        run_pipeline(&image, &out, &opts)
    };
    match run() {
        Ok(manifest) => {
            let stages = manifest
                .get("stages")
                .cloned()
                .unwrap_or(Json::Obj(Vec::new()));
            println!("{}", stages.to_pretty(true, true));
            let verify_status = stages
                .get("verify")
                .and_then(|v| v.get("status"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if verify_status == "fail" {
                1
            } else {
                0
            }
        }
        Err(exc) => {
            eprintln!("error: {exc}");
            2
        }
    }
}

fn cmd_extract(rest: &[String]) -> i32 {
    let prog = "wince-analyzer extract";
    let specs = vec![flag("out"), bool_flag("cross-check")];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = PathBuf::from(require_positional(&args, prog, "image")?);
        let out = PathBuf::from(require_out(&args, prog)?);
        check_image(&image, "extract")?;
        check_out_dir(&out, "extract")?;
        let (_rows, summary) = build_fat_inventory(
            &image,
            &out.join("fat-inventory.json"),
            args.has("cross-check"),
        )?;
        Ok(summary)
    };
    match run() {
        Ok(summary) => {
            println!("{}", summary.to_pretty(true, true));
            0
        }
        Err(exc) => {
            eprintln!("error: extract: {exc}");
            2
        }
    }
}

fn cmd_infer(rest: &[String]) -> i32 {
    let prog = "wince-analyzer infer";
    let specs = vec![
        flag("out"),
        flag("cache"),
        flag_default("limit-modules", "0"),
        flag("qemu-pass-evidence"),
        flag("qemu-strong-proof"),
        flag("qemu-split-adjudication"),
        flag("qemu-arity-evidence"),
        flag("retdec-argc"),
        flag("ghidra-argc"),
        bool_flag("no-internal-retdec"),
        bool_flag("no-internal-ghidra"),
        bool_flag("no-qemu-pass"),
        flag("dynamic-registration-evidence"),
        bool_flag("no-dynamic-registration"),
        bool_flag("no-wrapper-forward-argc"),
        bool_flag("no-zeroarg-twin"),
        // Additional evidence lanes (explicit per-image files only;
        // nothing is bundled).
        flag("resolutions"),
        flag("qemu-slot-passthrough"),
        flag("qemu-suspend-enum"),
        flag("qemu-zeroarg-evidence"),
        flag("qemu-measured-arity-evidence"),
        flag("loso-mask"),
    ];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = require_positional(&args, prog, "image")?;
        let limit_modules = parse_limit(&args, prog)?;
        check_image(Path::new(&image), "infer")?;
        check_limit(limit_modules, "infer")?;
        if let Some(p) = args.get("qemu-pass-evidence") {
            check_file_arg(
                p,
                "--qemu-pass-evidence",
                "infer",
                "pass the measured-QEMU evidence file, or omit \
                 --qemu-pass-evidence to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("qemu-arity-evidence") {
            check_file_arg(
                p,
                "--qemu-arity-evidence",
                "infer",
                "pass the measured-arity evidence file, or omit \
                 --qemu-arity-evidence to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("qemu-strong-proof") {
            check_file_arg(
                p,
                "--qemu-strong-proof",
                "infer",
                "pass the measured-QEMU strong-proof file, or omit \
                 --qemu-strong-proof to skip that evidence lane",
            )?;
        }
        if let Some(p) = args.get("qemu-split-adjudication") {
            check_file_arg(
                p,
                "--qemu-split-adjudication",
                "infer",
                "pass the measured-QEMU split-adjudication file, or \
                 omit --qemu-split-adjudication to skip the round-18 \
                 live split pass",
            )?;
        }
        if let Some(p) = args.get("retdec-argc") {
            check_file_arg(
                p,
                "--retdec-argc",
                "infer",
                "pass the RetDec batch output (retdec-argc.json) for \
                 this image, or omit --retdec-argc to skip the RetDec \
                 layer",
            )?;
        }
        if let Some(p) = args.get("ghidra-argc") {
            check_file_arg(
                p,
                "--ghidra-argc",
                "infer",
                "pass the Ghidra analyser output \
                 (ghidra-analyzer.json) for this image, or omit \
                 --ghidra-argc to skip the Ghidra layer",
            )?;
        }
        if args.has("no-qemu-pass") && args.get("qemu-pass-evidence").is_some()
        {
            return Err(
                "infer: --no-qemu-pass and --qemu-pass-evidence \
                 conflict — drop one of them"
                    .into(),
            );
        }
        if args.has("no-qemu-pass") && args.get("qemu-strong-proof").is_some()
        {
            return Err(
                "infer: --no-qemu-pass and --qemu-strong-proof conflict \
                 — drop one of them"
                    .into(),
            );
        }
        if args.has("no-dynamic-registration")
            && args.get("dynamic-registration-evidence").is_some()
        {
            return Err(
                "infer: --no-dynamic-registration and \
                 --dynamic-registration-evidence conflict — drop one \
                 of them"
                    .into(),
            );
        }
        let out = PathBuf::from(require_out(&args, prog)?);
        check_out_dir(&out, "infer")?;
        let mut opts = InferOptions::new(&image, &out.to_string_lossy());
        opts.cache_dir = Some(
            args.get("cache")
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    out.join("cache").to_string_lossy().into_owned()
                }),
        );
        opts.limit_modules = limit_modules.max(0) as usize;
        opts.qemu_pass_evidence =
            args.get("qemu-pass-evidence").map(|s| s.to_string());
        opts.apply_qemu_pass = !args.has("no-qemu-pass");
        opts.dynamic_registration_evidence = args
            .get("dynamic-registration-evidence")
            .map(|s| s.to_string());
        opts.apply_dynamic_registration =
            !args.has("no-dynamic-registration");
        opts.apply_wrapper_forward_argc =
            !args.has("no-wrapper-forward-argc");
        opts.apply_zeroarg_twin = !args.has("no-zeroarg-twin");
        opts.retdec_argc_path =
            args.get("retdec-argc").map(|s| s.to_string());
        opts.ghidra_argc_path =
            args.get("ghidra-argc").map(|s| s.to_string());
        opts.internal_retdec = !args.has("no-internal-retdec");
        opts.internal_ghidra = !args.has("no-internal-ghidra");
        opts.qemu_arity_evidence =
            args.get("qemu-arity-evidence").map(|s| s.to_string());
        opts.qemu_strong_proof_path =
            args.get("qemu-strong-proof").map(|s| s.to_string());
        opts.qemu_split_adjudication_path = args
            .get("qemu-split-adjudication")
            .map(|s| s.to_string());
        opts.resolutions_path =
            args.get("resolutions").map(|s| s.to_string());
        opts.qemu_slot_passthrough_path =
            args.get("qemu-slot-passthrough").map(|s| s.to_string());
        opts.qemu_suspend_enum_path =
            args.get("qemu-suspend-enum").map(|s| s.to_string());
        opts.qemu_zeroarg_evidence =
            args.get("qemu-zeroarg-evidence").map(|s| s.to_string());
        opts.qemu_measured_arity_evidence = args
            .get("qemu-measured-arity-evidence")
            .map(|s| s.to_string());
        if let Some(text) = args.get("loso-mask") {
            opts.loso_mask = crate::loso::parse_mask(text)?;
        }
        let mut progress = |s: &str| {
            println!("{s}");
            use std::io::Write;
            let _ = std::io::stdout().flush();
        };
        let (_results, summary) = run_inference(&opts, &mut progress)?;
        Ok(summary)
    };
    match run() {
        Ok(summary) => {
            println!("{}", summary.to_pretty(true, true));
            0
        }
        Err(exc) => {
            eprintln!("error: infer: {exc}");
            2
        }
    }
}

fn cmd_generate(rest: &[String]) -> i32 {
    let prog = "wince-analyzer generate";
    let specs = vec![
        flag("out"),
        flag("fat-inventory"),
        flag("inference"),
        flag_default("convention", DEFAULT_CONVENTION),
        flag_default("screen", "unknown"),
        flag("content-data-ext"),
        flag("nand-evidence"),
        flag("retired-conflicts"),
    ];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = require_positional(&args, prog, "image")?;
        let out = require_out(&args, prog)?;
        let convention = check_convention(&args, prog)?;
        check_image(Path::new(&image), "generate")?;
        check_out_dir(Path::new(&out), "generate")?;
        validate_common_inputs(
            "generate",
            args.get("inference"),
            args.get("fat-inventory"),
            args.get("retired-conflicts"),
            args.get("screen"),
        )?;
        let opts = AnalyzeOptions {
            fat_inventory_path: args
                .get("fat-inventory")
                .map(|s| s.to_string()),
            inference_path: args.get("inference").map(|s| s.to_string()),
            screen: args.get("screen").unwrap_or("unknown").to_string(),
            nand_evidence_path: args
                .get("nand-evidence")
                .map(|s| s.to_string()),
            retired_conflicts_path: args
                .get("retired-conflicts")
                .map(|s| s.to_string()),
            content_data_extensions: args.get_all("content-data-ext"),
            // Generate-only runs cannot reproduce masked
            // inferences under the shipped configuration;
            // calibration is measured by analyze.
            loso_calibration: None,
        };
        generate_kit(&image, &out, &opts, &convention)
    };
    match run() {
        Ok(stats) => {
            // Python: json.dumps(stats, indent=1)
            println!("{}", stats.to_pretty(false, true));
            0
        }
        Err(exc) => {
            eprintln!("error: generate: {exc}");
            2
        }
    }
}

fn cmd_verify(rest: &[String]) -> i32 {
    let prog = "wince-analyzer verify";
    let specs = vec![
        flag("out"),
        flag("old-kit"),
        flag_default("clang", "clang-18"),
    ];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let kit = PathBuf::from(require_positional(&args, prog, "kit")?);
        let workdir = args
            .get("out")
            .map(PathBuf::from)
            .unwrap_or_else(|| kit.clone());
        stage_verify(
            &kit,
            &workdir,
            args.get("clang").unwrap_or("clang-18"),
            args.get("old-kit"),
        )
    };
    match run() {
        Ok(summary) => {
            // Python: json.dumps(summary, indent=1)
            println!("{}", summary.to_pretty(false, true));
            match summary.get("status").and_then(|v| v.as_str()) {
                Some("pass") | Some("skipped") => 0,
                _ => 1,
            }
        }
        Err(exc) => {
            eprintln!("error: verify: {exc}");
            2
        }
    }
}

fn cmd_coverage(rest: &[String]) -> i32 {
    let prog = "wince-analyzer coverage";
    let specs = vec![flag("out"), flag("fat-inventory")];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<(Json, PathBuf), String> {
        let image = require_positional(&args, prog, "image")?;
        check_image(Path::new(&image), "coverage")?;
        if let Some(p) = args.get("fat-inventory") {
            check_file_arg(
                p,
                "--fat-inventory",
                "coverage",
                "pass the FAT inventory JSON from a previous extract \
                 stage, or omit it",
            )?;
        }
        let out = PathBuf::from(require_out(&args, prog)?);
        check_out_dir(&out, "coverage")?;
        let mut progress = |s: &str| {
            println!("  {s}");
            use std::io::Write;
            let _ = std::io::stdout().flush();
        };
        let inv = build_exhaustive_inventory(
            &image,
            args.get("fat-inventory"),
            &mut progress,
        )?;
        Ok((inv, out))
    };
    match run() {
        Ok((inv, out)) => {
            let write = || -> Result<(), String> {
                std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
                write_json(&out.join("coverage.json"), &inv)?;
                write_json(
                    &out.join("boot-blob.json"),
                    inv.get("boot_blob").unwrap_or(&Json::Null),
                )?;
                write_json(
                    &out.join("rom-files.json"),
                    inv.get("rom_files").unwrap_or(&Json::Null),
                )?;
                write_json(
                    &out.join("exe-modules.json"),
                    inv.get("exe_modules").unwrap_or(&Json::Null),
                )?;
                let nand_pe = inv
                    .get("fat_scan")
                    .and_then(|f| f.get("pe_files"))
                    .cloned()
                    .unwrap_or(Json::Null);
                write_json(&out.join("nand-pe.json"), &nand_pe)?;
                write_json(
                    &out.join("diag-nk-search.json"),
                    inv.get("diag_nk_search").unwrap_or(&Json::Null),
                )?;
                Ok(())
            };
            if let Err(exc) = write() {
                eprintln!("error: coverage: {exc}");
                return 2;
            }
            println!(
                "{}",
                inv.get("counts")
                    .cloned()
                    .unwrap_or(Json::Null)
                    .to_pretty(true, true)
            );
            0
        }
        Err(exc) => {
            eprintln!("error: coverage: {exc}");
            2
        }
    }
}

fn cmd_info(rest: &[String]) -> i32 {
    let prog = "wince-analyzer info";
    let specs = vec![flag("out")];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = PathBuf::from(require_positional(&args, prog, "image")?);
        let workdir = args
            .get("out")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(".wince-info"));
        check_image(&image, "info")?;
        std::fs::create_dir_all(&workdir).map_err(|e| e.to_string())?;
        stage_parse(&image, &workdir)
    };
    match run() {
        Ok(summary) => {
            println!("{}", summary.to_pretty(true, true));
            0
        }
        Err(exc) => {
            eprintln!("error: info: {exc}");
            2
        }
    }
}

fn cmd_strip_nand(rest: &[String]) -> i32 {
    let prog = "wince-analyzer strip-nand";
    let specs = vec![
        flag("out"),
        flag("nand-geometry"),
        flag("pages-per-block"),
        bool_flag("keep-bad-blocks"),
    ];
    let args = match parse_or_exit(rest, &specs, prog) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<Json, String> {
        let image = require_positional(&args, prog, "image")?;
        let out = require_out(&args, prog)?;
        let geometry = args.get("nand-geometry").ok_or_else(|| {
            format!(
                "{prog}: error: the following arguments are required: \
                 --nand-geometry"
            )
        })?;
        check_image(Path::new(&image), "strip-nand")?;
        let (page, spare) = parse_nand_geometry(geometry)?;
        let pages_per_block = match args.get("pages-per-block") {
            Some(text) => Some(text.parse::<u64>().map_err(|_| {
                format!(
                    "{prog}: error: argument --pages-per-block: invalid \
                     int value: '{text}'"
                )
            })?),
            None => None,
        };
        strip_nand(
            &image,
            &out,
            page,
            spare,
            pages_per_block,
            !args.has("keep-bad-blocks"),
        )
    };
    match run() {
        Ok(report) => {
            println!("{}", report.to_pretty(true, true));
            0
        }
        Err(exc) => {
            eprintln!("error: strip-nand: {exc}");
            2
        }
    }
}

// Keep sha256_hex referenced for the fat-inventory hash path tests.
#[allow(dead_code)]
fn _sha256_hex_keep(data: &[u8]) -> String {
    sha256_hex(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utcnow_shape() {
        let s = utcnow();
        assert!(s.ends_with("+00:00"), "{s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
    }

    #[test]
    fn civil_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20000), (2024, 10, 4));
    }

    #[test]
    fn screen_validation() {
        assert!(check_screen("800x480", "analyze").is_ok());
        assert!(check_screen("unknown", "analyze").is_ok());
        assert!(check_screen("800", "analyze").is_err());
        assert!(check_screen("x480", "analyze").is_err());
    }

    #[test]
    fn stage_resolution() {
        assert_eq!(
            resolve_stages(Some("parse,extract"), None).unwrap(),
            vec!["parse", "extract"]
        );
        assert_eq!(
            resolve_stages(None, Some("generate")).unwrap(),
            vec!["generate", "verify"]
        );
        assert!(resolve_stages(Some("bogus"), None).is_err());
    }
}
