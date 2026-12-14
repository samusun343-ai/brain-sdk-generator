//! Windows CE raw XIP ROM image parser (flat NB0 / raw XIP region).
//! Ported from `formats/romimage.py` with identical semantics
//! (golden-checked against it on the input image: header, module PE
//! bytes, file bytes, copy table, extensions, model string).
//!
//! Format (public knowledge: Microsoft romldr.h / romimage behaviour
//! as documented by the CE community, e.g. the CERF ROM-container
//! reference and the extract-wince-rom tool):
//!
//! * The region starts at a load base `physfirst` (a kernel VA).
//!   At `physfirst + 0x40` sits the `ECEC` marker, followed by the
//!   VA of the ROMHDR/TOC (`pTOC`) and the offset of the ROMHDR
//!   from `physfirst`.
//! * The ROMHDR (84 bytes) records the region span, module/file
//!   counts, RAM layout, copy table, CPU type and an optional
//!   extension (ROMPID) chain. Immediately after it comes the TOC:
//!   `nummods` 32-byte module entries, then `numfiles` 28-byte file
//!   entries. All VAs convert to file offsets by subtracting the
//!   load base.
//! * Each module is described by an `e32_rom` header (a compacted
//!   PE optional header) plus `objcnt` `o32_rom` section records
//!   (24 bytes each). A section with flag `0x2000` and
//!   `psize < vsize` is compressed (CE LZX / CE3 BIN scheme).
//!   `realaddr` may differ from `vbase + rva` ("split address"),
//!   and two records may share one RVA (RAM overlay on XIP).
//! * The rebuilt PE is a reconstruction: the ROM builder strips
//!   base relocations, so emitted PEs are marked
//!   `IMAGE_FILE_RELOCS_STRIPPED` unless a valid `.reloc` survived.
//!   CE metadata PE cannot express is carried in an appended
//!   `.cerom` section (magic `'CER1'`).
//!
//! Outer containers: a `B000FF` record file is flattened first (see
//! [`crate::b000ff`]); an eMMC dump is handled by [`parse_emmc`],
//! which locates the type-`0x10` OS-image partition in the MBR.

use crate::b000ff::{flatten_b000ff, B000ffContainer, B000FF_MAGIC};
use std::collections::BTreeSet;

pub const ROMHDR_SIZE: usize = 84;
pub const TOCENTRY_SIZE: usize = 32;
pub const FILEENTRY_SIZE: usize = 28;
pub const O32_SIZE: usize = 24;

pub const ECEC_SIGNATURE: &[u8] = b"ECEC";
pub const ECEC_OFFSET: usize = 0x40;

const MODEL_SCAN_WINDOW: usize = 0x10000;

pub const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
pub const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
pub const IMAGE_SCN_COMPRESSED: u32 = 0x2000;

pub const KNOWN_MACHINES: &[u16] = &[
    0x01C0, 0x01C2, 0x01C4, 0x014C, 0x01A2, 0x01A3, 0x01A6, 0x0162, 0x0166, 0x0168, 0x0169,
    0x0266, 0x0366, 0x0466,
];

/// CE e32 data-directory index -> PE data-directory index.
const CE_TO_PE_DD: [Option<usize>; 9] = [
    Some(0),
    Some(1),
    Some(2),
    Some(3),
    Some(4),
    Some(5),
    Some(6),
    Some(12),
    Some(14),
];
const DD_NAMES_SHORT: [&str; 9] = [
    ".edata", ".idata", ".rsrc", ".pdata", ".certs", ".reloc", ".debug", ".imd", ".msp",
];

const CEROM_SECTION_NAME: &[u8; 8] = b".cerom\0\0";
const CEROM_MAGIC: u32 = 0x3152_4543; // 'CER1' little-endian
const CEROM_VERSION: u32 = 1;
const CEROM_HDR_SIZE: usize = 0x18;
const CEROM_OBJ_SIZE: usize = 0x2C;
const CEROM_TOC_SIZE: usize = 0x24;
const CEROM_SECTION_FLAGS: u32 = 0x4200_0040;

pub type RomResult<T> = Result<T, String>;

#[derive(Debug, Clone)]
pub struct Partition {
    pub index: usize,
    pub ptype: u8,
    pub lba: u32,
    pub sectors: u32,
}

impl Partition {
    pub fn offset(&self) -> u64 {
        self.lba as u64 * 512
    }
    pub fn size(&self) -> u64 {
        self.sectors as u64 * 512
    }
}

#[derive(Debug, Clone, Default)]
pub struct RomHeader {
    pub dllfirst: u32,
    pub dlllast: u32,
    pub physfirst: u32,
    pub physlast: u32,
    pub nummods: u32,
    pub ram_start: u32,
    pub ram_free: u32,
    pub ram_end: u32,
    pub copy_entries: u32,
    pub copy_offset: u32,
    pub profile_len: u32,
    pub profile_offset: u32,
    pub numfiles: u32,
    pub kernel_flags: u32,
    pub fs_ram_percent: u32,
    pub drivglob_start: u32,
    pub drivglob_len: u32,
    pub cpu_type: u16,
    pub misc_flags: u16,
    pub extensions: u32,
    pub tracking_start: u32,
    pub tracking_len: u32,
    /// File offset of the ROMHDR in the region.
    pub offset: usize,
    /// VA from the ECEC marker (0 if structural).
    pub ptoc_va: u32,
}

#[derive(Debug, Clone)]
pub struct TocModule {
    pub index: usize,
    pub name: String,
    pub attributes: u32,
    pub filetime: u64,
    pub file_size: u32,
    pub e32_va: u32,
    pub o32_va: u32,
    pub load_va: u32,
    /// Filename VA, kept for the .cerom TOC block.
    pub fname_va: u32,
}

#[derive(Debug, Clone)]
pub struct RomFileEntry {
    pub index: usize,
    pub name: String,
    pub attributes: u32,
    pub filetime: u64,
    pub real_size: u32,
    pub comp_size: u32,
    pub load_va: u32,
    pub data: Vec<u8>,
    pub compressed: bool,
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub pe: Vec<u8>,
    pub origin: &'static str,
    pub toc_index: usize,
    pub e32_va: u32,
    pub o32_va: u32,
    pub load_va: u32,
    pub file_size: u32,
    pub attributes: u32,
    pub filetime: u64,
    pub machine: u16,
    pub image_base: u32,
    pub entry_rva: u32,
    /// [(name, rva, vsize, flags)]
    pub sections: Vec<(String, u32, u64, u32)>,
}

#[derive(Debug, Clone)]
pub struct RomImage {
    pub header: RomHeader,
    pub load_base: u64,
    pub romhdr_offset: usize,
    pub modules: Vec<Module>,
    pub files: Vec<RomFileEntry>,
    /// [(src, dst, copy_len, dest_len)]
    pub copy_table: Vec<[u32; 4]>,
    /// [(type, name, data)]
    pub extensions: Vec<(u32, String, Vec<u8>)>,
    /// Model identification string from the ROM's own header record,
    /// detected by [`detect_model_string`]; "" when absent.
    pub model: String,
    /// Outer-container provenance (None for a flat span / eMMC dump):
    /// the B000FF container plus the XIP-region count recorded in
    /// its summary.
    pub container: Option<(B000ffContainer, usize)>,
    /// File offset of the XIP region start (nonzero for a WM6-style
    /// image whose XIP partition sits after a partition table).
    pub xip_file_offset: usize,
}

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

fn u16le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn put16(data: &mut [u8], off: usize, v: u16) {
    data[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(data: &mut [u8], off: usize, v: u32) {
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Python `bytes.decode("ascii", "replace")`.
fn decode_ascii_replace(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
        .collect()
}

fn read_ascii(data: &[u8], off: i64) -> String {
    read_ascii_max(data, off, 256)
}

fn read_ascii_max(data: &[u8], off: i64, maxlen: usize) -> String {
    if off < 0 || off as usize >= data.len() {
        return String::new();
    }
    let off = off as usize;
    let limit = (off + maxlen).min(data.len());
    let end = data[off..limit]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(limit);
    decode_ascii_replace(&data[off..end])
}

fn align(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

// ---------------------------------------------------------------------------
// MBR
// ---------------------------------------------------------------------------

pub fn parse_mbr(data: &[u8]) -> RomResult<Vec<Partition>> {
    if data.len() < 512 || &data[510..512] != b"\x55\xaa" {
        return Err("no valid MBR signature (55 AA) at sector 0".into());
    }
    let mut parts = Vec::new();
    for i in 0..4 {
        let e = 0x1BE + i * 16;
        let ptype = data[e + 4];
        let lba = u32le(data, e + 8);
        let sectors = u32le(data, e + 12);
        if ptype == 0 || sectors == 0 {
            continue;
        }
        parts.push(Partition { index: i, ptype, lba, sectors });
    }
    Ok(parts)
}

/// The Windows CE OS image lives in the type-0x10 partition.
pub fn find_os_partition(parts: &[Partition]) -> Option<&Partition> {
    parts.iter().find(|p| p.ptype == 0x10)
}

// ---------------------------------------------------------------------------
// ROMHDR location
// ---------------------------------------------------------------------------

/// All ECEC markers whose pTOC VA looks like a CE kernel VA.
/// Returns [(ecec_offset, ptoc_va, romhdr_offset_field)].
pub fn find_ecec(data: &[u8]) -> Vec<(usize, u32, u32)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        // SWAR scan for the marker DWORD (the region can be tens of
        // MB; a byte-wise windows() scan dominates parse time).
        let idx = match find_marker(data, pos) {
            Some(p) => p,
            None => break,
        };
        pos = idx + 4;
        if idx + 12 <= data.len() {
            let ptoc_va = u32le(data, idx + 4);
            let roff = u32le(data, idx + 8);
            if (0x8000_0000..0xC000_0000).contains(&ptoc_va) && roff < 0x1000_0000 {
                out.push((idx, ptoc_va, roff));
            }
        }
    }
    out
}

/// First offset >= `from` where the ECEC marker DWORD occurs.
fn find_marker(data: &[u8], from: usize) -> Option<usize> {
    const MARKER: u32 = 0x4345_4345; // "ECEC" little-endian
    let mut i = from;
    // Unaligned u32 loads in 8-byte strides, SWAR zero-byte test on
    // the xor with the marker broadcast into both halves.
    while i + 8 <= data.len() {
        // SWAR search for 'E' (the marker's first byte) at any
        // alignment, then verify the full DWORD at each candidate.
        let w = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        let x = w ^ 0x4545_4545_4545_4545u64;
        let mut hit = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
        while hit != 0 {
            let j = i + (hit.trailing_zeros() as usize) / 8;
            if j + 4 <= data.len() && u32le(data, j) == MARKER {
                return Some(j);
            }
            hit &= hit - 1;
        }
        i += 8;
    }
    while i + 4 <= data.len() {
        if u32le(data, i) == MARKER {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_romhdr(data: &[u8], off: i64) -> Option<RomHeader> {
    if off < 0 || off as usize + ROMHDR_SIZE > data.len() {
        return None;
    }
    let off = off as usize;
    let f: Vec<u32> = (0..17).map(|i| u32le(data, off + i * 4)).collect();
    let hdr = RomHeader {
        dllfirst: f[0],
        dlllast: f[1],
        physfirst: f[2],
        physlast: f[3],
        nummods: f[4],
        ram_start: f[5],
        ram_free: f[6],
        ram_end: f[7],
        copy_entries: f[8],
        copy_offset: f[9],
        profile_len: f[10],
        profile_offset: f[11],
        numfiles: f[12],
        kernel_flags: f[13],
        fs_ram_percent: f[14],
        drivglob_start: f[15],
        drivglob_len: f[16],
        cpu_type: u16le(data, off + 68),
        misc_flags: u16le(data, off + 70),
        extensions: u32le(data, off + 72),
        tracking_start: u32le(data, off + 76),
        tracking_len: u32le(data, off + 80),
        offset: off,
        ptoc_va: 0,
    };
    if hdr.dllfirst > hdr.dlllast {
        return None;
    }
    if hdr.physfirst > hdr.physlast {
        return None;
    }
    if hdr.physlast - hdr.physfirst > 0x1000_0000 {
        return None;
    }
    if hdr.nummods > 10000 || hdr.numfiles > 50000 {
        return None;
    }
    Some(hdr)
}

/// Locate every XIP region: [(hdr, romhdr_off, load_base)].
///
/// Primary path: the ECEC marker's own fields close the loop
/// (`physfirst + (romhdr_off - region_start) == pTOC`). Fallback: a
/// structural scan for a ROMHDR whose TOC resolves printable module
/// names, a majority of them executable (`.dll` / `.exe`) names
/// (pre-CE3 images carry no ECEC marker). No specific module name
/// is required: a kernel image need not be called `nk.exe`.
pub fn resolve_regions(data: &[u8]) -> Vec<(RomHeader, usize, u64)> {
    let mut regions = Vec::new();
    for (ecec_off, ptoc_va, roff_field) in find_ecec(data) {
        let xip_base = ecec_off.saturating_sub(ECEC_OFFSET) as i64;
        let mut candidates: Vec<(i64, i64)> = Vec::new();
        if roff_field != 0 {
            // ROMHDR file offset is xip_base + roff_field and the
            // load base (physfirst) is pTOC - roff_field. (A
            // WM6-style image carries the XIP region at a nonzero
            // file offset; assuming xip_base == 0 rejects it.)
            candidates.push((xip_base + roff_field as i64, ptoc_va as i64 - roff_field as i64));
        }
        // Alternates when the +0x48 field is absent/zero.
        candidates.push((ptoc_va as i64 - xip_base, xip_base));
        let mirror = xip_base | 0x8000_0000;
        if mirror != xip_base {
            candidates.push((ptoc_va as i64 - mirror, mirror));
        }
        for mask in [0xFF00_0000u32, 0xF000_0000] {
            let cand_load = (ptoc_va & mask) as i64;
            candidates.push((ptoc_va as i64 - cand_load, cand_load));
        }
        for (romhdr_off, load_base) in candidates {
            let mut hdr = match parse_romhdr(data, romhdr_off) {
                Some(h) if (1..=4096).contains(&h.nummods) => h,
                _ => continue,
            };
            // Strong check: physfirst must reproduce pTOC.
            if (hdr.physfirst as i64 + (romhdr_off - xip_base)) & 0xFFFF_FFFF
                != ptoc_va as i64
            {
                continue;
            }
            hdr.ptoc_va = ptoc_va;
            regions.push((hdr, romhdr_off as usize, load_base as u64));
            break;
        }
    }

    if regions.is_empty() {
        if let Some((romhdr_off, load_base, ptoc_va)) = find_romhdr_structural(data) {
            if let Some(mut hdr) = parse_romhdr(data, romhdr_off as i64) {
                hdr.ptoc_va = ptoc_va;
                regions.push((hdr, romhdr_off, load_base));
            }
        }
    }
    regions
}

/// Structural ROMHDR scan (ECEC-less / pre-CE3 images). Also used
/// by input-kind detection so such a flat ROM is classified
/// `flat-xip`, not `unknown`.
pub fn find_romhdr_structural(data: &[u8]) -> Option<(usize, u64, u32)> {
    let n = data.len();
    if n <= ROMHDR_SIZE {
        return None;
    }
    let mut off = 0usize;
    while off < n - ROMHDR_SIZE {
        let physfirst = u32le(data, off + 8);
        if physfirst >= 0x8000_0000 {
            let physlast = u32le(data, off + 12);
            if physfirst < physlast && physlast as u64 <= physfirst as u64 + 0x1000_0000 {
                if let Some(hdr) = parse_romhdr(data, off as i64) {
                    if (1..=4096).contains(&hdr.nummods) {
                        let load_base = hdr.physfirst as i64;
                        let toc_start = off + ROMHDR_SIZE;
                        let mut names_ok = true;
                        let mut checked = 0usize;
                        let mut executable_names = 0usize;
                        for i in 0..hdr.nummods.min(32) as usize {
                            let e = toc_start + i * TOCENTRY_SIZE;
                            if e + TOCENTRY_SIZE > n {
                                names_ok = false;
                                break;
                            }
                            let fname_va = u32le(data, e + 0x10);
                            let fname_off = fname_va as i64 - load_base;
                            if !(0 <= fname_off && fname_off < n as i64 - 1) {
                                names_ok = false;
                                break;
                            }
                            let name = read_ascii(data, fname_off);
                            if name.is_empty()
                                || name.chars().any(|c| (c as u32) < 0x20 || (c as u32) > 0x7E)
                            {
                                names_ok = false;
                                break;
                            }
                            checked += 1;
                            let lower = name.to_lowercase();
                            if lower.ends_with(".dll") || lower.ends_with(".exe") {
                                executable_names += 1;
                            }
                        }
                        // Structural acceptance, no module-name
                        // literal: every checked TOC name resolved
                        // to printable ASCII and a majority are
                        // executable module names. Random data
                        // satisfying the ROMHDR field checks plus
                        // up to 32 in-range filename VAs resolving
                        // to such names is not a plausible false
                        // positive; an image whose kernel module
                        // has some other name is still found.
                        if names_ok && checked > 0 && executable_names * 2 > checked {
                            return Some((
                                off,
                                load_base as u64,
                                (load_base as u64 + off as u64) as u32,
                            ));
                        }
                    }
                }
            }
        }
        off += 4;
    }
    None
}

// ---------------------------------------------------------------------------
// e32_rom header (compacted PE optional header in ROM)
// ---------------------------------------------------------------------------
//
// Two layouts in the wild: legacy (data directories at +0x20) and
// extended (a 4-byte timestamp at +0x20, directories at +0x24;
// CE5+/CE6). CE 2.x layouts put the directories at +0x1C / +0x18;
// handled by the same auto-detector for completeness.

const E32_DD_LEGACY: usize = 0x20;
const E32_DD_EXTENDED: usize = 0x24;
const E32_DD_CE2: usize = 0x1C;
const E32_DD_CE20: usize = 0x18;

#[derive(Debug, Clone)]
pub struct E32Info {
    pub objcnt: u16,
    pub imgflags: u16,
    pub entry_rva: u32,
    pub vbase: u32,
    pub sub_maj: u16,
    pub sub_min: u16,
    pub stackmax: u32,
    pub vsize: u32,
    pub timestamp: u32,
    pub ce_dds: [(u32, u32); 9],
    pub subsystem: u16,
    pub sect14_rva: u32,
    pub sect14_size: u32,
    pub is_ce2: bool,
}

fn parse_e32_base(data: &[u8], off: usize, dd_offset: usize) -> Option<E32Info> {
    if off + dd_offset + 72 > data.len() {
        return None;
    }
    let objcnt = u16le(data, off);
    let imgflags = u16le(data, off + 2);
    let entry_rva = u32le(data, off + 4);
    let vbase = u32le(data, off + 8);
    let sub_maj = u16le(data, off + 0x0C);
    let sub_min = u16le(data, off + 0x0E);
    let mut stackmax = u32le(data, off + 0x10);
    let (vsize, timestamp, subsystem, sect14_rva, sect14_size);
    if dd_offset == E32_DD_CE20 {
        vsize = u32le(data, off + 0x10);
        stackmax = 0;
        subsystem = u16le(data, off + 0x14);
        sect14_rva = 0;
        sect14_size = 0;
        timestamp = 0;
    } else if dd_offset == E32_DD_CE2 {
        vsize = u32le(data, off + 0x14);
        subsystem = u16le(data, off + 0x18);
        sect14_rva = 0;
        sect14_size = 0;
        timestamp = 0;
    } else {
        vsize = u32le(data, off + 0x14);
        timestamp = if dd_offset == E32_DD_EXTENDED { u32le(data, off + 0x20) } else { 0 };
        let subsys_off = dd_offset + 72;
        subsystem = if off + subsys_off + 2 <= data.len() {
            u16le(data, off + subsys_off)
        } else {
            9
        };
        sect14_rva = u32le(data, off + 0x18);
        sect14_size = u32le(data, off + 0x1C);
    }
    let mut ce_dds = [(0u32, 0u32); 9];
    for (i, dd) in ce_dds.iter_mut().enumerate() {
        let d = off + dd_offset + i * 8;
        *dd = (u32le(data, d), u32le(data, d + 4));
    }
    Some(E32Info {
        objcnt,
        imgflags,
        entry_rva,
        vbase,
        sub_maj,
        sub_min,
        stackmax,
        vsize,
        timestamp,
        ce_dds,
        subsystem,
        sect14_rva,
        sect14_size,
        is_ce2: dd_offset == E32_DD_CE2 || dd_offset == E32_DD_CE20,
    })
}

fn e32_layout_valid(info: &E32Info) -> bool {
    let ok_subsys: &[u16] = if info.is_ce2 {
        &[1, 2, 3, 4, 7, 9, 10, 11]
    } else {
        &[1, 2, 3, 7, 9, 10, 11]
    };
    if !ok_subsys.contains(&info.subsystem) {
        return false;
    }
    let vsize = info.vsize as u64;
    if vsize == 0 || vsize > 0x1000_0000 {
        return false;
    }
    for &(rva, sz) in &info.ce_dds {
        let (rva, sz) = (rva as u64, sz as u64);
        if rva != 0 && rva > vsize {
            return false;
        }
        if sz != 0 && sz > vsize {
            return false;
        }
        if rva != 0 && sz != 0 && rva + sz > vsize + 0x1000 {
            return false;
        }
        // Real directories sit in their own sections, never in the header.
        if rva != 0 && rva < 0x100 {
            return false;
        }
    }
    true
}

fn e32_layout_score(info: &E32Info) -> i32 {
    let mut score = 0;
    for &(rva, sz) in &info.ce_dds {
        if rva != 0 && rva & 0xFFF == 0 {
            score += 2;
        }
        if rva != 0 && sz != 0 {
            score += 1;
        }
    }
    score
}

/// Detect the e32_rom data-directory layout.
pub fn parse_e32_auto(data: &[u8], off: usize) -> Option<(E32Info, usize)> {
    let mut candidates: Vec<(i32, E32Info, usize)> = Vec::new();
    for dd_off in [E32_DD_EXTENDED, E32_DD_LEGACY, E32_DD_CE2, E32_DD_CE20] {
        if let Some(info) = parse_e32_base(data, off, dd_off) {
            if e32_layout_valid(&info) {
                candidates.push((e32_layout_score(&info), info, dd_off));
            }
        }
    }
    // Python sorts by -score (stable): highest score, earliest layout.
    candidates.sort_by_key(|c| -c.0);
    candidates.into_iter().next().map(|(_, info, dd)| (info, dd))
}

// ---------------------------------------------------------------------------
// CE3 BIN decompression (compressed sections/files)
// ---------------------------------------------------------------------------
//
// Block format: flag byte, 8 tokens LSB-first; bit 0 = literal,
// 1 = match. Match byte t: low = t & 0xF, high = (t >> 4) & 0xF.
//   low == 1 -> short match: length 2, src = di - high - 2.
//   low == 0 -> long match: src = (b1 << 4) | high, length = b2 + 17.
//   low >  1 -> medium match: src = (b1 << 4) | high, length = low + 1.
// The stream is prefixed by a 3-byte uncompressed size and a table
// of 3-byte block end-offsets (block size 4 KB / 2 KB / 1 KB).

fn ce3_block(src: &[u8], dst_max: usize) -> Vec<u8> {
    let mut out = vec![0u8; dst_max];
    let mut si = 0usize;
    let mut di = 0usize;
    while si < src.len() && di < dst_max {
        let flag = src[si];
        si += 1;
        for bit in 0..8 {
            if si >= src.len() || di >= dst_max {
                break;
            }
            let t = src[si];
            si += 1;
            if flag & (1 << bit) == 0 {
                out[di] = t;
                di += 1;
            } else {
                let low = t & 0xF;
                let high = (t >> 4) & 0xF;
                let (length, src_pos);
                if low == 1 {
                    length = 2usize;
                    src_pos = di as i64 - high as i64 - 2;
                } else {
                    if si >= src.len() {
                        out.truncate(di);
                        return out;
                    }
                    let b = src[si];
                    si += 1;
                    src_pos = ((b as i64) << 4) | high as i64;
                    if low == 0 {
                        if si >= src.len() {
                            out.truncate(di);
                            return out;
                        }
                        length = src[si] as usize + 17;
                        si += 1;
                    } else {
                        length = low as usize + 1;
                    }
                }
                for k in 0..length {
                    if di >= dst_max {
                        break;
                    }
                    let p = src_pos + k as i64;
                    out[di] = if 0 <= p && (p as usize) < dst_max {
                        out[p as usize]
                    } else {
                        0
                    };
                    di += 1;
                }
            }
        }
    }
    out.truncate(di);
    out
}

/// Decompress one CE3 BIN stream; None when it does not parse.
pub fn ce3_bin_decompress(src: &[u8], out_size: usize) -> Option<Vec<u8>> {
    if src.len() < 3 {
        return None;
    }
    let uncomp_size = (src[0] as usize) | ((src[1] as usize) << 8) | ((src[2] as usize) << 16);
    for block_bits in [12u32, 11, 10] {
        let num_blocks = (uncomp_size >> block_bits) + 2;
        if src.len() < 3 * num_blocks {
            continue;
        }
        let block_size = 1usize << block_bits;
        let mut out: Vec<u8> = Vec::new();
        let mut prev_end = 3 * num_blocks;
        let mut ok = true;
        for i in 1..num_blocks {
            let end = (src[i * 3] as usize)
                | ((src[i * 3 + 1] as usize) << 8)
                | ((src[i * 3 + 2] as usize) << 16);
            if end > src.len() || end < prev_end {
                ok = false;
                break;
            }
            let want = (uncomp_size - out.len()).min(block_size);
            let block_out = ce3_block(&src[prev_end..end], want);
            if block_out.len() != want {
                ok = false;
                break;
            }
            out.extend_from_slice(&block_out);
            prev_end = end;
        }
        if ok && prev_end == src.len() && out.len() == uncomp_size {
            if out.len() < out_size {
                out.resize(out_size, 0);
            }
            out.truncate(out_size);
            return Some(out);
        }
    }
    None
}

fn decompress_section(src: &[u8], out_size: usize) -> RomResult<Vec<u8>> {
    // CE4+ ROMs use LZX, which needs an external decoder; the CE3
    // BIN scheme is implemented here. Refuse rather than silently
    // ship zero-filled bytes.
    ce3_bin_decompress(src, out_size).ok_or_else(|| {
        "compressed ROM payload uses the CE4+ LZX scheme, which this \
         parser does not implement (needs an LZX decoder); refusing to \
         emit zero-filled bytes"
            .to_string()
    })
}

// ---------------------------------------------------------------------------
// PE32 assembly from e32_rom + o32_rom
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Section {
    name: [u8; 8],
    vsize: u64,
    rva: u32,
    raw_size: u64,
    flags: u32,
    data: Vec<u8>,
    foff: u64,
    raw_a: u64,
}

fn section_name(flags: u32, rva: u32, ce_dds: &[(u32, u32)], vsize: Option<u64>) -> [u8; 8] {
    // A data directory claims the section name only when the
    // section's vsize matches the directory size (guards shared-RVA
    // overlays).
    for (idx, &(dd_rva, dd_sz)) in ce_dds.iter().enumerate() {
        if dd_rva == rva && dd_sz > 0 {
            if let Some(v) = vsize {
                if v != dd_sz as u64 {
                    continue;
                }
            }
            match idx {
                2 => return *b".rsrc\0\0\0",
                3 => return *b".pdata\0\0",
                5 => return *b".reloc\0\0",
                _ => {}
            }
        }
    }
    if flags & 0x20 != 0 {
        *b".text\0\0\0"
    } else if flags & 0x80 != 0 {
        *b".bss\0\0\0\0"
    } else if flags & 0x40 != 0 {
        if flags & 0x8000_0000 != 0 {
            *b".data\0\0\0"
        } else {
            *b".rdata\0\0"
        }
    } else {
        *b".sec\0\0\0\0"
    }
}

/// One section per RVA group goes in the PE table. A record whose
/// `(rva, vsize)` exactly matches a data directory's `(rva, size)`
/// wins its RVA group; without a match, prefer psize > 0, ties take
/// the lowest index. The rest become .cerom shadows. No module name
/// is consulted.
pub fn pick_primary_indices(
    o32_records: &[[u32; 6]],
    ce_dds: Option<&[(u32, u32)]>,
) -> BTreeSet<usize> {
    let mut by_rva: Vec<(u32, Vec<usize>)> = Vec::new();
    for (i, rec) in o32_records.iter().enumerate() {
        match by_rva.iter_mut().find(|(r, _)| *r == rec[1]) {
            Some((_, v)) => v.push(i),
            None => by_rva.push((rec[1], vec![i])),
        }
    }
    let mut dd_by_rva: Vec<(u32, Vec<(usize, u32)>)> = Vec::new();
    for (dd_i, &(dd_rva, dd_sz)) in ce_dds.unwrap_or(&[]).iter().enumerate() {
        if dd_sz > 0 {
            match dd_by_rva.iter_mut().find(|(r, _)| *r == dd_rva) {
                Some((_, v)) => v.push((dd_i, dd_sz)),
                None => dd_by_rva.push((dd_rva, vec![(dd_i, dd_sz)])),
            }
        }
    }
    let mut primaries = BTreeSet::new();
    for (rva, indices) in &by_rva {
        let dds: &[(usize, u32)] = dd_by_rva
            .iter()
            .find(|(r, _)| r == rva)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[]);
        let mut matches: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| dds.iter().any(|&(_, dd_sz)| o32_records[i][0] == dd_sz))
            .collect();
        if !matches.is_empty() {
            matches.sort_by_key(|&i| {
                (
                    dds.iter()
                        .filter(|&&(_, dd_sz)| o32_records[i][0] == dd_sz)
                        .map(|&(dd_i, _)| dd_i)
                        .min()
                        .unwrap_or(usize::MAX),
                    i,
                )
            });
            primaries.insert(matches[0]);
            continue;
        }
        let with_bytes: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| o32_records[i][2] > 0)
            .collect();
        primaries.insert(if with_bytes.is_empty() { indices[0] } else { with_bytes[0] });
    }
    primaries
}

#[derive(Default)]
struct TocDict {
    e32_offset: u32,
    o32_offset: u32,
    name_offset: u32,
    load_va: u32,
    file_size: u32,
    attributes: u32,
    filetime_lo: u32,
    filetime_hi: u32,
    e32_vsize: u32,
}

fn build_cerom_blob(
    o32_records: &[[u32; 6]],
    extraction_state: &[(u32, u32)],
    primary_indices: &BTreeSet<usize>,
    toc: &TocDict,
    get_shadow_bytes: &dyn Fn(usize) -> RomResult<Vec<u8>>,
) -> RomResult<Vec<u8>> {
    let n = o32_records.len();
    let obj_off = CEROM_HDR_SIZE;
    let toc_off = obj_off + n * CEROM_OBJ_SIZE;
    let shadow_off = toc_off + CEROM_TOC_SIZE;
    let mut shadows: Vec<Option<(usize, Vec<u8>)>> = vec![None; n];
    let mut cur = shadow_off;
    for (i, rec) in o32_records.iter().enumerate() {
        if !primary_indices.contains(&i) && rec[2] > 0 {
            let data = get_shadow_bytes(i)?;
            let len = data.len();
            shadows[i] = Some((cur, data));
            cur += len;
        }
    }
    let mut blob = vec![0u8; cur];
    for (i, v) in [
        CEROM_MAGIC,
        CEROM_VERSION,
        CEROM_HDR_SIZE as u32,
        n as u32,
        CEROM_OBJ_SIZE as u32,
        toc_off as u32,
    ]
    .iter()
    .enumerate()
    {
        put32(&mut blob, i * 4, *v);
    }
    for (i, rec) in o32_records.iter().enumerate() {
        let (s_off, s_size) = match &shadows[i] {
            Some((off, data)) => (*off as u32, data.len() as u32),
            None => (0, 0),
        };
        let (flags_ae, psize_ae) = extraction_state[i];
        let fields = [
            rec[0],
            rec[1],
            rec[2],
            rec[3],
            rec[4],
            rec[5],
            if primary_indices.contains(&i) { 0 } else { 1 },
            s_off,
            s_size,
            flags_ae,
            psize_ae,
        ];
        for (j, v) in fields.iter().enumerate() {
            put32(&mut blob, obj_off + i * CEROM_OBJ_SIZE + j * 4, *v);
        }
    }
    for (j, v) in [
        toc.e32_offset,
        toc.o32_offset,
        toc.name_offset,
        toc.load_va,
        toc.file_size,
        toc.attributes,
        toc.filetime_lo,
        toc.filetime_hi,
        toc.e32_vsize,
    ]
    .iter()
    .enumerate()
    {
        put32(&mut blob, toc_off + j * 4, *v);
    }
    for shadow in shadows.into_iter().flatten() {
        let (off, data) = shadow;
        blob[off..off + data.len()].copy_from_slice(&data);
    }
    Ok(blob)
}

fn is_valid_reloc_blob(blob: &[u8], size: usize) -> bool {
    if blob.len() < 8 || size < 8 {
        return false;
    }
    let mut pos = 0usize;
    let mut seen = 0usize;
    while pos + 8 <= size && pos + 8 <= blob.len() {
        let page_rva = u32le(blob, pos);
        let block_size = u32le(blob, pos + 4) as usize;
        if block_size < 8 || block_size % 2 != 0 || block_size > size - pos {
            return false;
        }
        if page_rva >= 0x1000_0000 {
            return false;
        }
        pos += block_size;
        seen += 1;
        if seen > 4096 {
            return false;
        }
    }
    seen > 0 && pos == size
}

fn existing_reloc_valid(sections: &[Section], ce_dds: &[(u32, u32)]) -> bool {
    let (rel_rva, rel_sz) = ce_dds[5];
    if rel_rva == 0 || rel_sz == 0 {
        return false;
    }
    for sec in sections {
        if sec.data.is_empty() {
            continue;
        }
        if sec.rva <= rel_rva && (rel_rva as u64) < sec.rva as u64 + sec.data.len() as u64 {
            let off = (rel_rva - sec.rva) as usize;
            let end = (off + rel_sz as usize).min(sec.data.len());
            return is_valid_reloc_blob(&sec.data[off..end], rel_sz as usize);
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_pe(
    imgflags: u16,
    entry_rva: u32,
    vbase: u32,
    sub_maj: u16,
    sub_min: u16,
    stackmax: u32,
    timestamp: u32,
    ce_dds: &[(u32, u32)],
    sections: &mut [Section],
    machine: u16,
    subsystem: u16,
    sect14_rva: u32,
    sect14_size: u32,
) -> Vec<u8> {
    const SA: u64 = 0x1000;
    let fa: u64 = if sub_maj >= 7 { 0x1000 } else { 0x200 };
    const PE_DDS: u32 = 16;
    let (os_maj, os_min) = if sub_maj >= 7 { (sub_maj, sub_min) } else { (4, 0) };
    let dll_chars: u16 = if sub_maj >= 6 { 0x0100 } else { 0 };

    let (dos_sz, pe_sig_sz, coff_sz, opt_sz) = (64usize, 4usize, 20usize, 224usize);
    let hdr_raw = dos_sz + pe_sig_sz + coff_sz + opt_sz + sections.len() * 40;
    let hdr_aligned = align(hdr_raw as u64, fa);

    let mut foff = hdr_aligned;
    for s in sections.iter_mut() {
        s.foff = foff;
        s.raw_a = if s.raw_size > 0 { align(s.raw_size, fa) } else { 0 };
        foff += s.raw_a;
    }

    let size_of_image = match sections.last() {
        Some(last) => align(last.rva as u64 + last.vsize, SA),
        None => align(hdr_aligned, SA),
    };

    let mut pe = vec![0u8; foff as usize];
    pe[0..2].copy_from_slice(b"MZ");
    put32(&mut pe, 0x3C, dos_sz as u32);
    let mut p = dos_sz;
    pe[p..p + 4].copy_from_slice(b"PE\0\0");
    p += 4;
    let chars = imgflags | IMAGE_FILE_EXECUTABLE_IMAGE;
    put16(&mut pe, p, machine);
    put16(&mut pe, p + 2, sections.len() as u16);
    put32(&mut pe, p + 4, timestamp);
    put16(&mut pe, p + 16, opt_sz as u16);
    put16(&mut pe, p + 18, chars);
    p += coff_sz;

    let o = p;
    let code_sz: u64 = sections.iter().filter(|s| s.flags & 0x20 != 0).map(|s| s.raw_a).sum();
    let idata_sz: u64 = sections.iter().filter(|s| s.flags & 0x40 != 0).map(|s| s.raw_a).sum();
    let udata_sz: u64 = sections.iter().filter(|s| s.flags & 0x80 != 0).map(|s| s.vsize).sum();
    let base_code = sections.first().map(|s| s.rva).unwrap_or(SA as u32);
    let base_data = sections
        .iter()
        .find(|s| s.flags & 0x40 != 0)
        .map(|s| s.rva)
        .unwrap_or(0);

    put16(&mut pe, o, 0x10B); // Magic = PE32
    put32(&mut pe, o + 4, code_sz as u32);
    put32(&mut pe, o + 8, idata_sz as u32);
    put32(&mut pe, o + 12, udata_sz as u32);
    put32(&mut pe, o + 16, entry_rva);
    put32(&mut pe, o + 20, base_code);
    put32(&mut pe, o + 24, base_data);
    put32(&mut pe, o + 28, vbase);
    put32(&mut pe, o + 32, SA as u32);
    put32(&mut pe, o + 36, fa as u32);
    put16(&mut pe, o + 40, os_maj);
    put16(&mut pe, o + 42, os_min);
    put16(&mut pe, o + 48, sub_maj);
    put16(&mut pe, o + 50, sub_min);
    put32(&mut pe, o + 56, size_of_image as u32);
    put32(&mut pe, o + 60, hdr_aligned as u32);
    put16(&mut pe, o + 68, subsystem);
    put16(&mut pe, o + 70, dll_chars);
    put32(&mut pe, o + 72, stackmax);
    put32(&mut pe, o + 76, 0x1000); // StackCommit
    put32(&mut pe, o + 80, 0x10_0000); // HeapReserve
    put32(&mut pe, o + 84, 0x1000); // HeapCommit
    put32(&mut pe, o + 92, PE_DDS);

    let dd_base = o + 96;
    for (ce_i, &(dd_rva, dd_sz)) in ce_dds.iter().enumerate() {
        if let Some(pe_i) = CE_TO_PE_DD.get(ce_i).copied().flatten() {
            if dd_rva != 0 {
                put32(&mut pe, dd_base + pe_i * 8, dd_rva);
                put32(&mut pe, dd_base + pe_i * 8 + 4, dd_sz);
            }
        }
    }
    if sect14_rva != 0 {
        put32(&mut pe, dd_base + 14 * 8, sect14_rva);
        put32(&mut pe, dd_base + 14 * 8 + 4, sect14_size);
    }
    p += opt_sz;

    for (i, s) in sections.iter().enumerate() {
        let h = p + i * 40;
        pe[h..h + 8].copy_from_slice(&s.name);
        put32(&mut pe, h + 8, s.vsize as u32);
        put32(&mut pe, h + 12, s.rva);
        put32(&mut pe, h + 16, s.raw_a as u32);
        put32(&mut pe, h + 20, s.foff as u32);
        put32(&mut pe, h + 36, s.flags & !0x2002);
    }

    for s in sections.iter() {
        if !s.data.is_empty() {
            let start = s.foff as usize;
            pe[start..start + s.data.len()].copy_from_slice(&s.data);
        }
    }
    pe
}

/// Populate DataDirectory[12] (IAT) from the import-descriptor walk.
/// The IAT bytes are left exactly as the ROM had them; only the
/// directory entry covering the union of the FirstThunk arrays is
/// filled in.
fn populate_iat_directory(pe_data: Vec<u8>) -> Vec<u8> {
    if pe_data.len() < 0x80 {
        return pe_data;
    }
    let mut pe = pe_data;
    let pe_off = u32le(&pe, 0x3C) as usize;
    if pe_off + 24 > pe.len() || &pe[pe_off..pe_off + 4] != b"PE\0\0" {
        return pe;
    }
    let num_sec = u16le(&pe, pe_off + 6) as usize;
    let opt_off = pe_off + 24;
    let opt_sz = u16le(&pe, pe_off + 20) as usize;
    let dd_base = opt_off + 96;
    if dd_base + 16 > pe.len() {
        return pe;
    }
    let imp_rva = u32le(&pe, dd_base + 8);
    let imp_sz = u32le(&pe, dd_base + 12);
    if imp_rva == 0 || imp_sz == 0 {
        return pe;
    }
    let sec_off = opt_off + opt_sz;
    let mut sec_map: Vec<(u32, u64, u32)> = Vec::new();
    for i in 0..num_sec {
        let h = sec_off + i * 40;
        if h + 24 > pe.len() {
            return pe;
        }
        let s_vsize = u32le(&pe, h + 8);
        let s_rva = u32le(&pe, h + 12);
        let s_rawsz = u32le(&pe, h + 16);
        let s_rawptr = u32le(&pe, h + 20);
        sec_map.push((s_rva, s_vsize.max(s_rawsz) as u64, s_rawptr));
    }
    let rva_to_foff = |rva: u32| -> i64 {
        for &(s_rva, s_sz, s_foff) in &sec_map {
            if s_rva <= rva && (rva as u64) < s_rva as u64 + s_sz {
                return s_foff as i64 + (rva - s_rva) as i64;
            }
        }
        -1
    };
    let imp_foff = rva_to_foff(imp_rva);
    if imp_foff < 0 {
        return pe;
    }
    let mut pos = imp_foff as usize;
    let mut iat_min_rva: Option<u32> = None;
    let mut iat_max_end: u64 = 0;
    while pos + 20 <= pe.len() {
        let ilt_rva = u32le(&pe, pos);
        let iat_rva = u32le(&pe, pos + 16);
        if ilt_rva == 0 && iat_rva == 0 {
            break;
        }
        pos += 20;
        if ilt_rva == 0 || iat_rva == 0 {
            continue;
        }
        let ilt_foff = rva_to_foff(ilt_rva);
        let iat_foff = rva_to_foff(iat_rva);
        if ilt_foff < 0 || iat_foff < 0 {
            continue;
        }
        let (ilt_foff, iat_foff) = (ilt_foff as usize, iat_foff as usize);
        let mut i = 0usize;
        loop {
            if ilt_foff + i * 4 + 4 > pe.len() || iat_foff + i * 4 + 4 > pe.len() {
                break;
            }
            let val = u32le(&pe, ilt_foff + i * 4);
            i += 1;
            if val == 0 {
                break;
            }
        }
        if i > 0 {
            iat_min_rva = Some(match iat_min_rva {
                Some(m) => m.min(iat_rva),
                None => iat_rva,
            });
            iat_max_end = iat_max_end.max(iat_rva as u64 + i as u64 * 4);
        }
    }
    if let Some(min_rva) = iat_min_rva {
        if iat_max_end > min_rva as u64 {
            put32(&mut pe, dd_base + 12 * 8, min_rva);
            put32(&mut pe, dd_base + 12 * 8 + 4, (iat_max_end - min_rva as u64) as u32);
        }
    }
    pe
}

// ---------------------------------------------------------------------------
// Module reconstruction
// ---------------------------------------------------------------------------

fn read_xip_sections(
    data: &[u8],
    load_base: u64,
    o32_off: usize,
    n: usize,
    ce_dds: &[(u32, u32)],
    vbase: u32,
) -> RomResult<(Vec<Section>, Vec<(u32, u32, u32)>)> {
    let mut sections = Vec::new();
    let mut realaddr_map = Vec::new();
    for s in 0..n {
        let so = o32_off + s * O32_SIZE;
        let rec: [u32; 6] = std::array::from_fn(|i| u32le(data, so + i * 4));
        let (sv, sr, sp, sd, sa, sf) = (rec[0], rec[1], rec[2], rec[3], rec[4], rec[5]);
        let mut raw: Vec<u8> = Vec::new();
        if sp > 0 && sd as u64 >= load_base {
            let d = (sd as u64 - load_base) as usize;
            if d + sp as usize <= data.len() {
                raw = data[d..d + sp as usize].to_vec();
                if sf & IMAGE_SCN_COMPRESSED != 0 && sp < sv && !raw.is_empty() {
                    raw = decompress_section(&raw, sv as usize)?;
                }
            }
        }
        let raw_size = if raw.is_empty() { sp as u64 } else { raw.len() as u64 };
        sections.push(Section {
            name: section_name(sf, sr, ce_dds, Some(sv as u64)),
            vsize: sv as u64,
            rva: sr,
            raw_size,
            flags: sf,
            data: raw,
            foff: 0,
            raw_a: 0,
        });
        if sa != 0 && sa as u64 != vbase as u64 + sr as u64 {
            realaddr_map.push((sr, sa, sv));
        }
    }
    Ok((sections, realaddr_map))
}

/// Add synthetic sections for data directories no section covers.
/// Bytes are fetched from the flat image at `vbase + dd_rva`; when
/// unavailable the directory entry is cleared.
fn add_dd_sections(
    data: &[u8],
    load_base: u64,
    sections: &mut Vec<Section>,
    ce_dds: &mut [(u32, u32)],
    vbase: u32,
) {
    const SA: u64 = 0x1000;
    for dd_i in 0..ce_dds.len() {
        let (dd_rva, dd_sz) = ce_dds[dd_i];
        if dd_rva == 0 || dd_sz == 0 {
            continue;
        }
        let covered = sections.iter().any(|sec| {
            sec.rva <= dd_rva
                && (dd_rva as u64) < sec.rva as u64 + sec.vsize.max(sec.raw_size)
        });
        if covered {
            continue;
        }
        let dd_flat = vbase as i64 + dd_rva as i64 - load_base as i64;
        if dd_flat >= 0 && dd_flat as usize + dd_sz as usize <= data.len() {
            let mut dd_data =
                data[dd_flat as usize..dd_flat as usize + dd_sz as usize].to_vec();
            // Bug-compatible with the Python original: _align rounds
            // up, so pad is <= 0 and the synthetic section lands at
            // the aligned-up RVA with no leading pad bytes.
            let mut sec_rva = align(dd_rva as u64, SA) as i64;
            if dd_rva as u64 % SA != 0 {
                let pad = dd_rva as i64 - sec_rva;
                if pad > 0 {
                    let mut padded = vec![0u8; pad as usize];
                    padded.extend_from_slice(&dd_data);
                    dd_data = padded;
                }
                sec_rva = dd_rva as i64 - pad;
            }
            let sname = if dd_i < DD_NAMES_SHORT.len() {
                DD_NAMES_SHORT[dd_i].to_string()
            } else {
                format!(".dd{dd_i}")
            };
            let mut name = [0u8; 8];
            let bytes = sname.as_bytes();
            name[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
            sections.push(Section {
                name,
                vsize: align(dd_data.len() as u64, SA),
                rva: sec_rva as u32,
                raw_size: dd_data.len() as u64,
                flags: 0x4000_0040, // CNT_INITIALIZED_DATA | MEM_READ
                data: dd_data,
                foff: 0,
                raw_a: 0,
            });
        } else {
            ce_dds[dd_i] = (0, 0);
        }
    }
}

/// Rebuild one module's PE from its e32_rom / o32_rom records.
pub fn reconstruct_module(
    data: &[u8],
    load_base: u64,
    toc: &TocModule,
    machine: u16,
) -> RomResult<Option<Module>> {
    let e32_off = toc.e32_va as i64 - load_base as i64;
    let o32_off = toc.o32_va as i64 - load_base as i64;
    if !(0 <= e32_off && (e32_off as usize) < data.len())
        || !(0 <= o32_off && (o32_off as usize) < data.len())
    {
        return Ok(None);
    }
    let (e32_off, o32_off) = (e32_off as usize, o32_off as usize);
    let info = match parse_e32_auto(data, e32_off) {
        Some((info, _)) => info,
        None => return Ok(None),
    };
    let n = info.objcnt as usize;
    if o32_off + n * O32_SIZE > data.len() {
        return Ok(None);
    }
    let vbase = info.vbase;
    let mut ce_dds: Vec<(u32, u32)> = info.ce_dds.to_vec();
    let mut imgflags = info.imgflags;

    let o32_records: Vec<[u32; 6]> = (0..n)
        .map(|s| std::array::from_fn(|i| u32le(data, o32_off + s * O32_SIZE + i * 4)))
        .collect();
    let primary_indices = pick_primary_indices(&o32_records, Some(&info.ce_dds));
    let has_shared_rva = {
        let mut rvas: Vec<u32> = o32_records.iter().map(|o| o[1]).collect();
        rvas.sort_unstable();
        rvas.dedup();
        rvas.len() != o32_records.len()
    };
    let has_split_addr = o32_records
        .iter()
        .any(|rec| rec[4] != 0 && rec[4] as u64 != vbase as u64 + rec[1] as u64);
    let needs_cerom = has_shared_rva || has_split_addr;

    let (mut sections, _realaddr_map) =
        read_xip_sections(data, load_base, o32_off, n, &info.ce_dds, vbase)?;
    add_dd_sections(data, load_base, &mut sections, &mut ce_dds, vbase);

    // One section per RVA group in the visible PE table; the rest
    // are shadows carried in .cerom. Entries past `n` are synthetic
    // data-directory sections and always stay.
    let mut pe_sections: Vec<Section> = Vec::new();
    for (i, sec) in sections.into_iter().enumerate() {
        if i >= n || primary_indices.contains(&i) {
            pe_sections.push(sec);
        }
    }
    let mut sections = pe_sections;

    if !existing_reloc_valid(&sections, &ce_dds) {
        sections.retain(|s| !s.name.starts_with(b".reloc"));
        ce_dds[5] = (0, 0);
        imgflags |= IMAGE_FILE_RELOCS_STRIPPED;
    }

    let toc_dict = TocDict {
        e32_offset: toc.e32_va,
        o32_offset: toc.o32_va,
        name_offset: toc.fname_va,
        load_va: toc.load_va,
        file_size: toc.file_size,
        attributes: toc.attributes,
        filetime_lo: (toc.filetime & 0xFFFF_FFFF) as u32,
        filetime_hi: (toc.filetime >> 32) as u32,
        e32_vsize: info.vsize,
    };

    let cerom_blob = if needs_cerom {
        let extraction_state: Vec<(u32, u32)> = o32_records
            .iter()
            .map(|rec| {
                if rec[5] & IMAGE_SCN_COMPRESSED != 0 && rec[2] < rec[0] {
                    (rec[5] & !IMAGE_SCN_COMPRESSED, rec[0])
                } else {
                    (rec[5], rec[2])
                }
            })
            .collect();
        let get_shadow = |i: usize| -> RomResult<Vec<u8>> {
            let rec = o32_records[i];
            let (sv, sp, sd, sf) = (rec[0], rec[2], rec[3], rec[5]);
            if sp == 0 {
                return Ok(Vec::new());
            }
            let d = sd as i64 - load_base as i64;
            if d < 0 || d as usize + sp as usize > data.len() {
                return Ok(Vec::new());
            }
            let mut raw = data[d as usize..d as usize + sp as usize].to_vec();
            if sf & IMAGE_SCN_COMPRESSED != 0 && sp < sv && !raw.is_empty() {
                raw = decompress_section(&raw, sv as usize)?;
            }
            Ok(raw)
        };
        build_cerom_blob(
            &o32_records,
            &extraction_state,
            &primary_indices,
            &toc_dict,
            &get_shadow,
        )?
    } else {
        build_cerom_blob(&[], &[], &BTreeSet::new(), &toc_dict, &|_| Ok(Vec::new()))?
    };

    // Append .cerom past the highest section.
    const SA: u64 = 0x1000;
    sections.sort_by_key(|s| s.rva);
    let cerom_rva = match sections.last() {
        Some(last) => align(last.rva as u64 + last.vsize.max(last.raw_size), SA),
        None => SA,
    };
    sections.push(Section {
        name: *CEROM_SECTION_NAME,
        vsize: cerom_blob.len() as u64,
        rva: cerom_rva as u32,
        raw_size: cerom_blob.len() as u64,
        flags: CEROM_SECTION_FLAGS,
        data: cerom_blob,
        foff: 0,
        raw_a: 0,
    });
    sections.sort_by_key(|s| s.rva);

    let pe_data = build_pe(
        imgflags,
        info.entry_rva,
        vbase,
        info.sub_maj,
        info.sub_min,
        info.stackmax,
        info.timestamp,
        &ce_dds,
        &mut sections,
        machine,
        info.subsystem,
        info.sect14_rva,
        info.sect14_size,
    );
    if pe_data.is_empty() {
        return Ok(None);
    }
    let pe_data = populate_iat_directory(pe_data);
    Ok(Some(Module {
        name: toc.name.clone(),
        pe: pe_data,
        origin: "rom-toc",
        toc_index: toc.index,
        e32_va: toc.e32_va,
        o32_va: toc.o32_va,
        load_va: toc.load_va,
        file_size: toc.file_size,
        attributes: toc.attributes,
        filetime: toc.filetime,
        machine,
        image_base: vbase,
        entry_rva: info.entry_rva,
        sections: sections
            .iter()
            .map(|s| {
                let end = s.name.iter().rposition(|&b| b != 0).map(|p| p + 1).unwrap_or(0);
                (
                    decode_ascii_replace(&s.name[..end]),
                    s.rva,
                    s.vsize,
                    s.flags,
                )
            })
            .collect(),
    }))
}

fn parse_copy_table(
    data: &[u8],
    load_base: u64,
    copy_va: u32,
    n_entries: u32,
) -> Vec<[u32; 4]> {
    if copy_va == 0 || n_entries == 0 || n_entries > 4096 {
        return Vec::new();
    }
    let base_off = copy_va as i64 - load_base as i64;
    if base_off < 0 || base_off as usize + n_entries as usize * 16 > data.len() {
        return Vec::new();
    }
    let base_off = base_off as usize;
    (0..n_entries as usize)
        .map(|i| std::array::from_fn(|j| u32le(data, base_off + i * 16 + j * 4)))
        .collect()
}

fn parse_extensions(
    data: &[u8],
    load_base: u64,
    head_va: u32,
) -> Vec<(u32, String, Vec<u8>)> {
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut node_va = head_va;
    while node_va != 0 && !seen.contains(&node_va) && chain.len() < 64 {
        seen.insert(node_va);
        let node_off = node_va as i64 - load_base as i64;
        if !(node_off >= 0 && node_off as usize + 20 <= data.len()) {
            break;
        }
        let node_off = node_off as usize;
        let type_ = u32le(data, node_off);
        let next_va = u32le(data, node_off + 4);
        let pdata_va = u32le(data, node_off + 8);
        let length = u32le(data, node_off + 12);
        let name_va = u32le(data, node_off + 16);
        if length > 0x1000_0000 {
            break;
        }
        if type_ == 0 && length == 0 && name_va == 0 && pdata_va == 0 {
            break;
        }
        let mut name = String::new();
        if name_va != 0 {
            let name_off = name_va as i64 - load_base as i64;
            if name_off >= 0 && (name_off as usize) < data.len().saturating_sub(1) {
                name = read_ascii(data, name_off);
            }
        }
        let mut blob = Vec::new();
        if length != 0 && pdata_va != 0 {
            let pdata_off = pdata_va as i64 - load_base as i64;
            if pdata_off >= 0 && pdata_off as usize + length as usize <= data.len() {
                blob = data[pdata_off as usize..pdata_off as usize + length as usize].to_vec();
            }
        }
        chain.push((type_, name, blob));
        node_va = next_va;
    }
    chain
}

/// Model identification string from the ROM's own header record.
///
/// Some XIP ROM families carry a fixed-width ASCII record in
/// the ROM header area holding manufacturer, model, version and
/// platform. Found by SCAN, never by a hardcoded offset or model
/// name: the first run of uppercase/digits/spaces/dashes (>= 32
/// chars) in the header area that splits into >= 3 fields with a
/// version field (`V` + digits). Returns the fields joined with
/// single spaces, or "" when the image carries no such record.
pub fn detect_model_string(data: &[u8]) -> String {
    let window = &data[..MODEL_SCAN_WINDOW.min(data.len())];
    let is_start = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    let is_run = |b: u8| is_start(b) || b == b' ' || b == b'-';
    let mut i = 0usize;
    while i < window.len() {
        if !is_start(window[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < window.len() && is_run(window[j]) {
            j += 1;
        }
        if j - i >= 32 {
            let fields: Vec<&[u8]> = window[i..j]
                .split(|&b| b == b' ')
                .filter(|f| !f.is_empty())
                .collect();
            let has_version = fields.iter().any(|f| {
                f.len() >= 2 && f[0] == b'V' && f[1..].iter().all(|b| b.is_ascii_digit())
            });
            if fields.len() >= 3 && has_version {
                return fields
                    .iter()
                    .map(|f| decode_ascii_replace(f))
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            // Regex finditer continues after the match, not inside it.
            i = j;
        } else {
            i = j.max(i + 1);
        }
    }
    String::new()
}

/// Parse a flat XIP ROM region (bytes) into header, modules, files.
/// When the XIP region starts at a nonzero offset in `data` (a
/// WM6-style image with a partition table up front), the region's
/// own slice is parsed and the offset recorded as
/// `RomImage::xip_file_offset`.
pub fn parse_rom_image(data: &[u8], machine_override: Option<u16>) -> RomResult<RomImage> {
    let regions = resolve_regions(data);
    if regions.is_empty() {
        return Err(
            "no XIP region found (no ECEC marker resolves to a valid \
             ROMHDR, structural scan failed)"
                .into(),
        );
    }
    let (hdr, romhdr_off, load_base) = regions.into_iter().next().unwrap();
    if hdr.ptoc_va != 0 {
        let xip_base = romhdr_off as i64 - (hdr.ptoc_va as i64 - hdr.physfirst as i64);
        if xip_base > 0 {
            let mut sub = parse_rom_image(&data[xip_base as usize..], machine_override)?;
            sub.xip_file_offset = xip_base as usize;
            return Ok(sub);
        }
        if xip_base < 0 {
            return Err(
                "ROMHDR location is inconsistent with its ECEC marker \
                 (the XIP region would start at a negative file \
                 offset) — refusing to parse"
                    .into(),
            );
        }
    }
    let machine = match machine_override {
        Some(m) => m,
        None => {
            if KNOWN_MACHINES.contains(&hdr.cpu_type) {
                hdr.cpu_type
            } else {
                return Err(format!(
                    "ROMHDR usCPUType 0x{:04X} names no known CPU; pass \
                     machine_override (an IMAGE_FILE_MACHINE value)",
                    hdr.cpu_type
                ));
            }
        }
    };

    let toc_start = romhdr_off + ROMHDR_SIZE;
    let files_start = toc_start + hdr.nummods as usize * TOCENTRY_SIZE;
    if files_start + hdr.numfiles as usize * FILEENTRY_SIZE > data.len() {
        return Err("TOC/file table runs past the end of the image".into());
    }

    let mut toc_modules = Vec::new();
    for i in 0..hdr.nummods as usize {
        let off = toc_start + i * TOCENTRY_SIZE;
        let f: [u32; 8] = std::array::from_fn(|j| u32le(data, off + j * 4));
        let (attrs, ft_lo, ft_hi, fsize, fname_va, e32_va, o32_va, loadoff) =
            (f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
        let name = {
            let n = read_ascii(data, fname_va as i64 - load_base as i64);
            if n.is_empty() {
                format!("mod_{i}")
            } else {
                n
            }
        };
        toc_modules.push(TocModule {
            index: i,
            name,
            attributes: attrs,
            filetime: ((ft_hi as u64) << 32) | ft_lo as u64,
            file_size: fsize,
            e32_va,
            o32_va,
            load_va: loadoff,
            fname_va,
        });
    }

    let mut modules = Vec::new();
    for toc in &toc_modules {
        match reconstruct_module(data, load_base, toc, machine)? {
            Some(m) => modules.push(m),
            None => {
                return Err(format!(
                    "module {:?} (TOC #{}) failed to reconstruct",
                    toc.name, toc.index
                ))
            }
        }
    }

    let mut files = Vec::new();
    for i in 0..hdr.numfiles as usize {
        let off = files_start + i * FILEENTRY_SIZE;
        let f: [u32; 7] = std::array::from_fn(|j| u32le(data, off + j * 4));
        let (attrs, ft_lo, ft_hi, real_size, comp_size, fname_va, loadoff) =
            (f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
        let name = {
            let n = read_ascii(data, fname_va as i64 - load_base as i64);
            if n.is_empty() {
                format!("file_{i}")
            } else {
                n
            }
        };
        let load_foff = loadoff as i64 - load_base as i64;
        let mut raw: Vec<u8> = Vec::new();
        let compressed = comp_size < real_size;
        if load_foff >= 0 && (load_foff as usize) < data.len() && comp_size > 0 {
            let start = load_foff as usize;
            let end = (start + comp_size as usize).min(data.len());
            raw = data[start..end].to_vec();
            if compressed {
                raw = decompress_section(&raw, real_size as usize)?;
            }
        }
        files.push(RomFileEntry {
            index: i,
            name,
            attributes: attrs,
            filetime: ((ft_hi as u64) << 32) | ft_lo as u64,
            real_size,
            comp_size,
            load_va: loadoff,
            data: raw,
            compressed,
        });
    }

    Ok(RomImage {
        copy_table: parse_copy_table(data, load_base, hdr.copy_offset, hdr.copy_entries),
        extensions: parse_extensions(data, load_base, hdr.extensions),
        model: detect_model_string(data),
        header: hdr,
        load_base,
        romhdr_offset: romhdr_off,
        modules,
        files,
        container: None,
        xip_file_offset: 0,
    })
}

// ---------------------------------------------------------------------------
// eMMC entry points
// ---------------------------------------------------------------------------

/// Largest file the no-MBR fallback in [`parse_emmc`] will load
/// whole into memory as a flat ROM image. A flat .nb0 is tens of
/// MB; a multi-GB dump with no MBR must be rejected, not slurped.
const FLAT_FALLBACK_MAX_BYTES: u64 = 512 << 20;

/// Parse the OS image out of an eMMC dump (MBR -> type-0x10
/// partition). A B000FF record file is sniffed by magic at offset 0
/// before the MBR attempt, flattened, and parsed as a flat ROM
/// image with container provenance attached. Falls back to treating
/// the whole file as a flat ROM image when it carries no MBR / no
/// type-0x10 partition and is small enough to load whole.
pub fn parse_emmc(path: &str, machine_override: Option<u16>) -> RomResult<RomImage> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut head = vec![0u8; 512];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    if head.starts_with(B000FF_MAGIC) {
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut whole = Vec::new();
        f.read_to_end(&mut whole).map_err(|e| e.to_string())?;
        let (flat, container) = flatten_b000ff(&whole)?;
        let mut rom = parse_rom_image(&flat, machine_override)?;
        let xip_regions = resolve_regions(&flat).len();
        rom.container = Some((container, xip_regions));
        return Ok(rom);
    }
    let parts = parse_mbr(&head).unwrap_or_default();
    if let Some(os_part) = find_os_partition(&parts) {
        // Read only the OS-image partition, never the whole dump.
        f.seek(SeekFrom::Start(os_part.offset()))
            .map_err(|e| e.to_string())?;
        let mut region = Vec::with_capacity(os_part.size() as usize);
        f.take(os_part.size())
            .read_to_end(&mut region)
            .map_err(|e| e.to_string())?;
        return parse_rom_image(&region, machine_override);
    }
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    if size > FLAT_FALLBACK_MAX_BYTES {
        return Err(format!(
            "image has no MBR / type-0x10 OS partition and is {size} \
             bytes, over the {FLAT_FALLBACK_MAX_BYTES}-byte flat-ROM \
             fallback limit — refusing to load it whole into memory; \
             extract the OS-image partition (or pass the flat .nb0) \
             instead"
        ));
    }
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut whole = Vec::new();
    f.read_to_end(&mut whole).map_err(|e| e.to_string())?;
    parse_rom_image(&whole, machine_override)
}

/// Parse a file that is itself a flat ROM image (e.g. a `.nb0`).
pub fn parse_file(path: &str, machine_override: Option<u16>) -> RomResult<RomImage> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    parse_rom_image(&data, machine_override)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbr_roundtrip() {
        let mut data = vec![0u8; 512];
        data[510] = 0x55;
        data[511] = 0xAA;
        let e = 0x1BE;
        data[e + 4] = 0x10;
        put32(&mut data, e + 8, 2048);
        put32(&mut data, e + 12, 65536);
        let parts = parse_mbr(&data).unwrap();
        assert_eq!(parts.len(), 1);
        let os = find_os_partition(&parts).unwrap();
        assert_eq!(os.offset(), 2048 * 512);
        assert_eq!(os.size(), 65536 * 512);
        assert!(parse_mbr(&[0u8; 512]).is_err());
    }

    #[test]
    fn model_string_scan() {
        let mut data = vec![0u8; 0x1000];
        let rec = b"VENDOR  MODEL9  V123            PLATFORM9";
        data[0x100..0x100 + rec.len()].copy_from_slice(rec);
        assert_eq!(detect_model_string(&data), "VENDOR MODEL9 V123 PLATFORM9");
        assert_eq!(detect_model_string(&[0u8; 0x1000]), "");
    }

    #[test]
    fn pick_primary_prefers_dd_match() {
        // Two records share RVA 0x1000; the second matches the
        // .pdata directory size and must win despite psize order.
        let records = [
            [0x2000, 0x1000, 0x2000, 0, 0, 0x40],
            [0x300, 0x1000, 0x300, 0, 0, 0x40],
        ];
        let mut dds = [(0u32, 0u32); 9];
        dds[3] = (0x1000, 0x300);
        let prim = pick_primary_indices(&records, Some(&dds));
        assert!(prim.contains(&1) && !prim.contains(&0));
        let prim = pick_primary_indices(&records, None);
        assert!(prim.contains(&0));
    }

    #[test]
    fn ecec_unaligned() {
        for pad in 0..16 {
            let mut data = vec![0u8; 64];
            data[pad..pad + 4].copy_from_slice(b"ECEC");
            put32(&mut data, pad + 4, 0x8020_0000);
            put32(&mut data, pad + 8, 0x1000);
            assert_eq!(find_ecec(&data), vec![(pad, 0x8020_0000, 0x1000)], "pad {pad}");
        }
    }

    /// Synthetic pre-CE3-style image: ROMHDR + TOC, no ECEC marker.
    fn structural_image(names: &[&str]) -> Vec<u8> {
        let physfirst: u32 = 0x8000_0000;
        let mut data = vec![0u8; 0x4000];
        let hdr_off = 0x1000usize;
        put32(&mut data, hdr_off + 8, physfirst);
        put32(&mut data, hdr_off + 12, physfirst + 0x4000);
        put32(&mut data, hdr_off + 16, names.len() as u32);
        let mut name_off = 0x2000usize;
        for (i, name) in names.iter().enumerate() {
            let e = hdr_off + ROMHDR_SIZE + i * TOCENTRY_SIZE;
            put32(&mut data, e + 0x10, physfirst + name_off as u32);
            data[name_off..name_off + name.len()].copy_from_slice(name.as_bytes());
            name_off += name.len() + 1;
        }
        data
    }

    #[test]
    fn structural_scan_needs_no_specific_kernel_name() {
        // No nk.exe anywhere: executable-name majority suffices.
        let data = structural_image(&["kernel.dll", "coredll.dll", "gwes.exe"]);
        let regions = resolve_regions(&data);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].1, 0x1000);
        // The historical shape still resolves.
        let data = structural_image(&["nk.exe", "coredll.dll"]);
        assert_eq!(resolve_regions(&data).len(), 1);
    }

    #[test]
    fn structural_scan_rejects_non_executable_names() {
        let data = structural_image(&["readme.txt", "data.bin", "notes.txt"]);
        assert!(resolve_regions(&data).is_empty());
        // A minority of executable names is not enough either.
        let data = structural_image(&["a.dll", "b.txt", "c.txt"]);
        assert!(resolve_regions(&data).is_empty());
    }

    #[test]
    fn rejects_non_rom() {
        assert!(parse_rom_image(&[0u8; 4096], None).is_err());
        assert!(parse_rom_image(&[], None).is_err());
    }
}
