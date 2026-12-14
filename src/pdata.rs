//! WinCE `.pdata` exception-directory reader: Rust port of
//! `formats/pdata.py` (stage 1), semantics identical including the
//! per-entry structural validation (prologue limit, end inside the
//! image, end-overshoot past the next distinct start) applied
//! BEFORE duplicate-start dedup, and trust decided per entry from
//! the decoded bytes, never from the module name.
//!
//! HARD LIMIT (carried over): prologue length/register contact must
//! never be used as argc evidence.

use crate::pe::PEFile;
use std::collections::BTreeMap;

pub const DD_EXCEPTION: usize = 3;

const MAX_PLAUSIBLE_PROLOGUE_INSNS: u32 = 32;
const MAX_PLAUSIBLE_END_OVERSHOOT_BYTES: u32 = 1000;
const MAX_ENCLOSING_WALK: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdataFunction {
    pub start_rva: u32,
    pub end_rva: u32,
    pub prologue_len: u32,
    pub length_insns: u32,
    pub is_arm32: bool,
    pub has_exception: bool,
    pub begin_va: u32,
}

impl PdataFunction {
    pub fn is_thumb(&self) -> bool {
        !self.is_arm32
    }
    pub fn length_bytes(&self) -> u32 {
        self.length_insns * if self.is_arm32 { 4 } else { 2 }
    }
    pub fn has_exact_end(&self) -> bool {
        self.end_rva > self.start_rva
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PdataResult {
    pub entries: Vec<PdataFunction>,
    pub by_start: BTreeMap<u32, PdataFunction>,
    pub source: String,
    pub notes: Vec<String>,
    pub n_raw: usize,
    pub n_dropped: usize,
    pub n_invalid: usize,
    pub n_zero_length: usize,
    pub n_thumb: usize,
    pub n_exception: usize,
}

impl PdataResult {
    pub fn starts(&self) -> Vec<u32> {
        self.by_start.keys().copied().collect()
    }

    /// The .pdata function containing `rva`, or None. Latest start
    /// <= rva, walking back a few entries for overlaps.
    pub fn enclosing(&self, rva: u32) -> Option<&PdataFunction> {
        for (_start, e) in self
            .by_start
            .range(..=rva)
            .rev()
            .take(MAX_ENCLOSING_WALK)
        {
            if e.start_rva <= rva && rva < e.end_rva {
                return Some(e);
            }
        }
        None
    }

    /// (end_rva, is_thumb) for scanning the function at start_rva.
    pub fn scan_bounds(&self, start_rva: u32, next_start: u32) -> (u32, bool) {
        if let Some(e) = self.by_start.get(&start_rva) {
            if e.has_exact_end() {
                return (e.end_rva, e.is_thumb());
            }
        }
        (next_start, false)
    }
}

fn image_limit(pe: &PEFile, data: &[u8]) -> u32 {
    let mut limit = 0u32;
    for s in &pe.sections {
        let end = s
            .virtual_address
            .wrapping_add(s.raw_size.max(s.virtual_size));
        if end > limit {
            limit = end;
        }
    }
    if limit == 0 {
        data.len() as u32
    } else {
        limit
    }
}

fn decode_entries(raw: &[u8], image_base: u32, limit: u32) -> (Vec<PdataFunction>, usize) {
    let mut entries = Vec::new();
    let mut n_dropped = 0usize;
    for chunk in raw.chunks_exact(8) {
        let begin_va = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let word = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        // Python uses signed arithmetic: begin_va - image_base may be
        // negative; keep that check exact with i64.
        let begin_rva = begin_va as i64 - image_base as i64;
        if begin_rva < 0 || begin_rva >= limit as i64 {
            n_dropped += 1;
            continue;
        }
        let prolog = word & 0xFF;
        let flen = (word >> 8) & 0x3F_FFFF;
        let is32 = (word >> 30) & 1 != 0;
        let exc = (word >> 31) & 1 != 0;
        let insn_bytes = if is32 { 4 } else { 2 };
        let start = begin_rva as u32;
        entries.push(PdataFunction {
            start_rva: start,
            end_rva: start.wrapping_add(flen.wrapping_mul(insn_bytes)),
            prologue_len: prolog,
            length_insns: flen,
            is_arm32: is32,
            has_exception: exc,
            begin_va,
        });
    }
    entries.sort_by_key(|e| e.start_rva);
    (entries, n_dropped)
}

fn is_plausible(e: &PdataFunction, limit: u32, next_start: u32) -> bool {
    if e.prologue_len > MAX_PLAUSIBLE_PROLOGUE_INSNS {
        return false;
    }
    if e.length_insns != 0 && e.end_rva > limit {
        return false;
    }
    if e.end_rva > next_start.wrapping_add(MAX_PLAUSIBLE_END_OVERSHOOT_BYTES) {
        return false;
    }
    true
}

/// Parse the .pdata exception directory of one module.
pub fn parse_pdata(pe: &PEFile, data: &[u8]) -> PdataResult {
    let mut res = PdataResult {
        source: "none".to_string(),
        ..Default::default()
    };
    let limit = image_limit(pe, data);
    let mut raw: Option<&[u8]> = None;
    if pe.data_directories.len() > DD_EXCEPTION {
        let (dd_rva, dd_size) = pe.data_directories[DD_EXCEPTION];
        if dd_rva != 0 && dd_size != 0 {
            match pe.rva_to_offset(dd_rva) {
                Some(off) => {
                    let end = (off + dd_size as usize).min(data.len());
                    raw = Some(if off <= data.len() {
                        &data[off..end]
                    } else {
                        &[]
                    });
                    res.source = "exception-directory".to_string();
                    if dd_size % 8 != 0 {
                        res.notes
                            .push(format!("pdata-size-not-multiple-of-8:{dd_size}"));
                    }
                }
                None => res.notes.push("pdata-directory-rva-unmapped".into()),
            }
        }
    }
    if raw.is_none() {
        for s in &pe.sections {
            if s.name == ".pdata" && s.raw_size >= 8 {
                let off = s.raw_offset as usize;
                let end = (off + s.raw_size as usize).min(data.len());
                raw = Some(if off <= data.len() {
                    &data[off..end]
                } else {
                    &[]
                });
                res.source = ".pdata-section".to_string();
                break;
            }
        }
    }
    let raw = match raw {
        Some(r) => r,
        None => {
            res.notes.push("no-exception-directory".into());
            return res;
        }
    };

    res.n_raw = raw.len() / 8;
    let (mut entries, n_dropped) = decode_entries(raw, pe.image_base, limit);
    res.n_dropped = n_dropped;
    if n_dropped != 0 {
        res.notes.push(format!("dropped-out-of-range:{n_dropped}"));
    }
    entries.sort_by_key(|e| e.start_rva);
    let mut distinct_starts: Vec<u32> = entries.iter().map(|e| e.start_rva).collect();
    distinct_starts.dedup();
    let next_of: BTreeMap<u32, u32> = distinct_starts
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            (
                s,
                if i + 1 < distinct_starts.len() {
                    distinct_starts[i + 1]
                } else {
                    limit
                },
            )
        })
        .collect();
    let mut plausible: Vec<PdataFunction> = Vec::new();
    let mut n_invalid = 0usize;
    for e in entries {
        if is_plausible(&e, limit, next_of[&e.start_rva]) {
            plausible.push(e);
        } else {
            n_invalid += 1;
        }
    }
    res.n_invalid = n_invalid;
    if n_invalid != 0 {
        res.notes.push(format!("dropped-implausible:{n_invalid}"));
    }
    let mut by_start: BTreeMap<u32, PdataFunction> = BTreeMap::new();
    for e in &plausible {
        by_start.entry(e.start_rva).or_insert(*e);
    }
    if by_start.len() != plausible.len() {
        res.notes.push(format!(
            "duplicate-starts:{}",
            plausible.len() - by_start.len()
        ));
    }
    res.entries = by_start.values().copied().collect();
    res.by_start = by_start;
    if res.n_raw != 0 && res.entries.is_empty() {
        res.notes
            .push("untrusted-pdata-format:no-plausible-entries".into());
    }
    res.n_zero_length = res.entries.iter().filter(|e| !e.has_exact_end()).count();
    res.n_thumb = res.entries.iter().filter(|e| e.is_thumb()).count();
    res.n_exception = res.entries.iter().filter(|e| e.has_exception).count();
    res
}
