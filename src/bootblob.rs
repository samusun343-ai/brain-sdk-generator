//! STMP boot-blob parser (partition type 0x53, Freescale i.MX28 family).
//!
//! The first partition of this image family is a raw boot stream, not a
//! filesystem and not a PE: it starts with a small header table whose
//! first word is the boot-stream signature `0x00112233`, carries one
//! `STMP` section marker inside the payload, and is otherwise a
//! high-entropy payload (encrypted and/or compressed bootloader code —
//! the ROM loader decrypts it with device keys the tool does not have),
//! followed by mostly-zero padding that repeats the device model record
//! found in the ROM header.
//!
//! This module is honest about that limit: it parses what is parseable
//! (header table, magic markers, strings, per-block entropy, zero
//! ranges, code-like blocks) and records that the payload has no PE
//! header, no export/import table and no plaintext ARM code to analyse.
//! It never invents bootloader functions.  All offsets, sizes and
//! strings come from the input image at runtime; nothing device-specific
//! is hardcoded — the partition is found from the MBR by type (0x53),
//! never by a fixed offset.
//!
//! Ported from `formats/bootblob.py`.  The code-like scan uses the
//! crate's own ARM decoder where Python used capstone opportunistically
//! (and returned [] without it): a word the decoder classes Unknown
//! stops the block scan, matching capstone's stop-at-first-undecodable
//! iteration.

use crate::arm::{decode_arm, Class};
use crate::model::Json;
use crate::romimage::parse_mbr;
use crate::sha256::sha256_hex;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};

pub const BOOT_PARTITION_TYPE: u8 = 0x53;
pub const BOOT_STREAM_SIGNATURE: u32 = 0x0011_2233;
pub const STMP_MAGIC: &[u8] = b"STMP";

/// Parsed STMP boot blob (one MBR partition).
#[derive(Debug, Clone)]
pub struct BootBlob {
    pub partition_index: i64,
    pub partition_type: u8,
    pub offset: u64,
    pub size: usize,
    pub sha256: String,
    pub signature: u32,
    pub signature_ok: bool,
    pub header_words: Vec<u32>,
    pub stmp_offsets: Vec<usize>,
    /// [{"offset", "text"}]
    pub ascii_strings: Vec<(usize, String)>,
    pub utf16_strings: Vec<String>,
    /// [{"offset", "length", "entropy", "nonzero"}]
    pub entropy_blocks: Vec<(usize, usize, f64, usize)>,
    /// [{"offset", "length"}]
    pub zero_ranges: Vec<(usize, usize)>,
    /// [{"offset", "length", "insns", "coverage"}]
    pub code_like_blocks: Vec<(usize, usize, usize, f64)>,
    pub has_pe_header: bool,
    pub payload_assessment: String,
    pub model_strings: Vec<String>,
}

/// Locate the boot partition from an MBR sector.
///
/// Returns `(index, type, offset, size)` for the first type-0x53
/// partition, or None.  No fixed offset is used.
pub fn find_boot_partition(mbr_data: &[u8]) -> Option<(usize, u8, u64, u64)> {
    let parts = parse_mbr(mbr_data).ok()?;
    for p in parts {
        if p.ptype == BOOT_PARTITION_TYPE {
            return Some((p.index, p.ptype, p.offset(), p.size()));
        }
    }
    None
}

/// Shannon entropy (bits/byte) of a block; 0.0 for empty/all-same.
pub fn block_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    // Python sums over dict values in first-seen order; the sum is
    // order-insensitive at the 2-decimal rounding applied by callers,
    // and exact for the all-same case.
    -counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

/// Printable ASCII runs: [(offset, text)] with length >= min_len.
/// (The Python regex matches runs of >= 4 then filters by min_len;
/// same result for min_len >= 4, and for smaller min_len the run
/// must still be >= 4 — replicated here.)
pub fn ascii_strings(data: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if (0x20..=0x7e).contains(&data[i]) {
            let start = i;
            while i < data.len() && (0x20..=0x7e).contains(&data[i]) {
                i += 1;
            }
            if i - start >= 4 && i - start >= min_len {
                out.push((
                    start,
                    String::from_utf8_lossy(&data[start..i]).into_owned(),
                ));
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Printable UTF-16LE runs (decoded text only), >= min_len chars.
/// Python regex: `(?:[\x20-\x7e]\x00){4,}` non-overlapping.
pub fn utf16_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if (0x20..=0x7e).contains(&data[i]) && data[i + 1] == 0 {
            let start = i;
            let mut text = String::new();
            while i + 1 < data.len()
                && (0x20..=0x7e).contains(&data[i])
                && data[i + 1] == 0
            {
                text.push(data[i] as char);
                i += 2;
            }
            if text.len() >= 4 && text.len() >= min_len {
                out.push(text);
            }
            let _ = start;
        } else {
            i += 1;
        }
    }
    out
}

/// Both string tables for a blob.
pub fn extract_strings(
    data: &[u8],
    min_len: usize,
) -> (Vec<(usize, String)>, Vec<String>) {
    (ascii_strings(data, min_len), utf16_strings(data, min_len))
}

fn zero_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0 {
            let start = i;
            while i < data.len() && data[i] == 0 {
                i += 1;
            }
            if i - start >= 512 {
                ranges.push((start, i - start));
            }
        } else {
            i += 1;
        }
    }
    ranges
}

/// Blocks that plausibly contain ARM code.
///
/// A block counts only when it is non-zero, holds many distinct
/// words (so a repeated padding word or a zero block — which a
/// decoder would happily "decode" as `andeq r0, r0, r0` — does not
/// count) and >=90% of its bytes decode as ARM instructions.
fn code_like_blocks(
    data: &[u8],
    block: usize,
) -> Vec<(usize, usize, usize, f64)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < data.len() {
        let chunk = &data[off..(off + block).min(data.len())];
        if chunk.len() >= 16 && chunk.iter().any(|b| *b != 0) {
            let words: HashSet<u32> = (0..chunk.len().saturating_sub(3))
                .step_by(4)
                .map(|i| {
                    u32::from_le_bytes(chunk[i..i + 4].try_into().unwrap())
                })
                .collect();
            if words.len() >= 16 {
                // Capstone iteration stops at the first undecodable
                // word; the crate decoder classes those Unknown.
                let mut insns = 0usize;
                let mut covered = 0usize;
                let mut i = 0;
                while i + 4 <= chunk.len() {
                    let word = u32::from_le_bytes(
                        chunk[i..i + 4].try_into().unwrap(),
                    );
                    let ins = decode_arm(word, 0x4000_0000 + (off + i) as u32);
                    if ins.class == Class::Unknown {
                        break;
                    }
                    insns += 1;
                    covered += ins.size as usize;
                    i += ins.size as usize;
                }
                if insns > 0 && covered as f64 >= 0.9 * chunk.len() as f64 {
                    out.push((
                        off,
                        chunk.len(),
                        insns,
                        py_round(covered as f64 / chunk.len() as f64, 3),
                    ));
                }
            }
        }
        off += block;
    }
    out
}

/// Python `round(x, ndigits)` (banker's rounding on the exact
/// binary value; f64::round_ties_even matches for these ranges).
pub fn py_round(x: f64, ndigits: i32) -> f64 {
    let scale = 10f64.powi(ndigits);
    (x * scale).round_ties_even() / scale
}

/// Model-like records among the ASCII strings.
///
/// Generic shape only: a run of >=16 chars that splits into >=3
/// fields with a version field (`V` + digits).  The text itself
/// always comes from the input image.
fn model_strings(strings: &[(usize, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (_, text) in strings {
        let text = text.trim();
        let fields: Vec<&str> = text.split_whitespace().collect();
        let has_version = fields.iter().any(|f| {
            f.len() >= 2
                && f.starts_with('V')
                && f[1..].chars().all(|c| c.is_ascii_digit())
        });
        if text.len() >= 16 && fields.len() >= 3 && has_version {
            out.push(text.to_string());
        }
    }
    out
}

/// Parse boot-blob bytes (the whole partition).
pub fn parse_boot_blob(
    data: &[u8],
    partition_index: i64,
    partition_type: u8,
    offset: u64,
) -> Result<BootBlob, String> {
    if data.len() < 64 {
        return Err(format!(
            "boot partition too small ({} bytes) to parse",
            data.len()
        ));
    }
    let words: Vec<u32> = (0..(64usize.min(data.len() - 3)))
        .step_by(4)
        .map(|i| u32::from_le_bytes(data[i..i + 4].try_into().unwrap()))
        .collect();
    let signature = words.first().copied().unwrap_or(0);
    let strings = ascii_strings(data, 4);
    // Per-64 KiB entropy profile (chunked: never holds a second copy).
    let mut entropy = Vec::new();
    let block = 65536;
    let mut off = 0;
    while off < data.len() {
        let chunk = &data[off..(off + block).min(data.len())];
        entropy.push((
            off,
            chunk.len(),
            py_round(block_entropy(chunk), 2),
            chunk.iter().filter(|b| **b != 0).count(),
        ));
        off += block;
    }
    let code_like = code_like_blocks(data, 4096);
    // Payload assessment from the evidence, not from a guess:
    // high-entropy first blocks + no PE + no code-like blocks means
    // the bootloader code is not analysable in the clear.
    let first = entropy.first().map(|e| e.2).unwrap_or(0.0);
    let assessment = if !code_like.is_empty() {
        "payload contains code-like ARM blocks; header + strings \
         parsed, no PE/import/export tables present"
    } else if first >= 7.5 {
        "payload is high-entropy (encrypted and/or compressed \
         bootloader code); no plaintext ARM code, no PE header, no \
         imports/exports recoverable from this partition alone"
    } else {
        "payload is not high-entropy; no PE header, no \
         imports/exports found"
    };
    let stmp_offsets: Vec<usize> = data
        .windows(STMP_MAGIC.len())
        .enumerate()
        .filter(|(_, w)| *w == STMP_MAGIC)
        .map(|(i, _)| i)
        .collect();
    Ok(BootBlob {
        partition_index,
        partition_type,
        offset,
        size: data.len(),
        sha256: sha256_hex(data),
        signature,
        signature_ok: signature == BOOT_STREAM_SIGNATURE,
        header_words: words,
        stmp_offsets,
        model_strings: model_strings(&strings),
        ascii_strings: strings,
        utf16_strings: utf16_strings(data, 4),
        entropy_blocks: entropy,
        zero_ranges: zero_ranges(data),
        code_like_blocks: code_like,
        has_pe_header: data.len() >= 2 && &data[..2] == b"MZ",
        payload_assessment: assessment.to_string(),
    })
}

/// Read + parse the STMP boot partition out of an image file.
///
/// Only the boot partition's bytes are read, never the whole dump.
/// Errors when the image has no type-0x53 partition.
pub fn parse_boot_partition(image_path: &str) -> Result<BootBlob, String> {
    let mut f =
        std::fs::File::open(image_path).map_err(|e| e.to_string())?;
    let mut head = vec![0u8; 512];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    let (index, ptype, offset, size) = find_boot_partition(&head)
        .ok_or_else(|| {
            "no type-0x53 (STMP boot) partition in the MBR".to_string()
        })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0u8; size as usize];
    let mut read = 0usize;
    while read < data.len() {
        let n = f
            .read(&mut data[read..])
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        read += n;
    }
    if read != size as usize {
        return Err(format!(
            "short read on boot partition: got {read} of {size} bytes"
        ));
    }
    parse_boot_blob(&data, index as i64, ptype, offset)
}

/// Python float JSON text: `json.dumps` uses float.__repr__
/// (shortest round-trip, always with a decimal point or exponent).
pub fn py_float(x: f64) -> String {
    if x == 0.0 {
        return if x.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let s = format!("{x}");
    if s.contains('.') || s.contains('e') || s.contains("inf") || s.contains("NaN")
    {
        s
    } else {
        format!("{s}.0")
    }
}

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

/// JSON-safe form of a BootBlob.
pub fn boot_blob_to_dict(blob: &BootBlob) -> Json {
    obj(vec![
        (
            "origin",
            obj(vec![
                ("partition", Json::Num(blob.partition_index.to_string())),
                (
                    "partition_type",
                    Json::Str(format!("{:#x}", blob.partition_type)),
                ),
                ("offset", int(blob.offset)),
                ("size", int(blob.size as u64)),
            ]),
        ),
        ("sha256", Json::Str(blob.sha256.clone())),
        ("signature", Json::Str(format!("{:#x}", blob.signature))),
        ("signature_ok", Json::Bool(blob.signature_ok)),
        (
            "header_words",
            Json::Arr(
                blob.header_words
                    .iter()
                    .map(|w| Json::Str(format!("{w:#x}")))
                    .collect(),
            ),
        ),
        (
            "stmp_offsets",
            Json::Arr(
                blob.stmp_offsets
                    .iter()
                    .map(|o| int(*o as u64))
                    .collect(),
            ),
        ),
        (
            "model_strings",
            Json::Arr(
                blob.model_strings
                    .iter()
                    .map(|s| Json::Str(s.clone()))
                    .collect(),
            ),
        ),
        (
            "ascii_strings",
            Json::Arr(
                blob.ascii_strings
                    .iter()
                    .map(|(offset, text)| {
                        obj(vec![
                            ("offset", int(*offset as u64)),
                            ("text", Json::Str(text.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "utf16_strings",
            Json::Arr(
                blob.utf16_strings
                    .iter()
                    .map(|s| Json::Str(s.clone()))
                    .collect(),
            ),
        ),
        (
            "entropy_blocks",
            Json::Arr(
                blob.entropy_blocks
                    .iter()
                    .map(|(offset, length, entropy, nonzero)| {
                        obj(vec![
                            ("offset", int(*offset as u64)),
                            ("length", int(*length as u64)),
                            ("entropy", Json::Num(py_float(*entropy))),
                            ("nonzero", int(*nonzero as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "zero_ranges",
            Json::Arr(
                blob.zero_ranges
                    .iter()
                    .map(|(offset, length)| {
                        obj(vec![
                            ("offset", int(*offset as u64)),
                            ("length", int(*length as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "code_like_blocks",
            Json::Arr(
                blob.code_like_blocks
                    .iter()
                    .map(|(offset, length, insns, coverage)| {
                        obj(vec![
                            ("offset", int(*offset as u64)),
                            ("length", int(*length as u64)),
                            ("insns", int(*insns as u64)),
                            ("coverage", Json::Num(py_float(*coverage))),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("has_pe_header", Json::Bool(blob.has_pe_header)),
        (
            "payload_assessment",
            Json::Str(blob.payload_assessment.clone()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_and_strings() {
        assert_eq!(block_entropy(&[]), 0.0);
        assert_eq!(block_entropy(&[7u8; 100]), 0.0);
        assert!((block_entropy(&[0u8, 1]) - 1.0).abs() < 1e-12);
        let data = b"\x00hello world\x00ab\x00abcd";
        assert_eq!(
            ascii_strings(data, 4),
            vec![
                (1usize, "hello world".to_string()),
                (16usize, "abcd".to_string())
            ]
        );
        let u16data: Vec<u8> = "test".bytes().flat_map(|b| [b, 0]).collect();
        assert_eq!(utf16_strings(&u16data, 4), vec!["test".to_string()]);
    }

    #[test]
    fn py_float_matches_python_repr() {
        assert_eq!(py_float(0.0), "0.0");
        assert_eq!(py_float(7.0), "7.0");
        assert_eq!(py_float(7.95), "7.95");
        assert_eq!(py_float(0.963), "0.963");
    }
}
