//! IMGFS (Windows Mobile 6+) parsing and directory walking.
//!
//! From Windows Mobile 6 the bulk of the OS no longer lives in a
//! single XIP TOC.  There is a small classic XIP up front (kernel,
//! found by its `ECEC` marker) and the rest of the OS in **IMGFS**,
//! a flash filesystem laid over the NOR/NAND image through a Flash
//! Translation Layer (FTL).
//!
//! Layout (verified in round 8 against the `eimgfs` reference
//! implementation — read-only, no code copied; the implementation
//! here is original, written from the verified layout facts; ported
//! from `formats/imgfs.py`):
//!
//! * The `MSFLSH50` FlashLayoutSector: magic at +0; u32 at +8 =
//!   total size in bytes of the reserved ("extra") entries; u32 at
//!   +12 = total size in bytes of the flash-region entries.
//!   Reserved entries (16 bytes each, at +16): name (8 ASCII bytes),
//!   start u32, size u32.  Region entries (28 bytes each, after the
//!   reserved entries): type u32 (0 = XIP, 1 = READONLY_FILESYS, 2
//!   = FILESYS), pstart u32, psize u32, lsize u32, blksectors u32,
//!   blkbytes u32, compact u32.  The sector is found by scanning
//!   sector boundaries (512, 1024, ..., 65536), not at a fixed
//!   offset.  The region list is parsed and reported; it is NOT used
//!   to locate the IMGFS region (the reference implementation
//!   locates it from the partition table / UUID instead, and the
//!   region fields' units are not pinned down by any consumer
//!   there).
//! * The IMGFS region starts with a 16-byte UUID.  All IMGFS
//!   offsets below are relative to the region start: for a
//!   partitioned image the region is the MBR type-`0x25` partition;
//!   for a flat image it is the UUID offset found by scanning.
//! * `imgfsheader` (at the region start): three u32s of 1 at
//!   0x10/0x14/0x18; direntsize u32 at 0x1c (must be 0x34 = 52);
//!   chunksperblock u32 at 0x20 (0x20); bytesperblock u32 at 0x24
//!   (0x800); u32 at 0x28 (0x1000, unnamed); compressiontype u32
//!   at 0x2c (`XPR` = 0x525058, `LZX` = 0x585a4c, `XPH` =
//!   0x485058); freesectorcount u32 at 0x30; hiddensectorcount u32
//!   at 0x34 (0x40).  Derived: bytesperchunk =
//!   bytesperblock/chunksperblock; entriesperblock =
//!   (bytesperblock-8)/direntsize.
//! * Directory blocks form a chained list starting at offset
//!   `bytesperblock` (the block after the header block).  Each
//!   block starts with magic u32 `0x2f5314ce` and next-block
//!   offset u32 (0 = end); entries start at block+8, `direntsize`
//!   bytes each, `entriesperblock` per block.
//! * Directory entries (`direntsize` = 52 bytes):
//!   `FileEntry` magic 0xFFFFF6FE (file) or 0xFFFFFEFE (module):
//!   +4 datatable u32 (0 in practice), +8 sectionlist u32 (offset
//!   of the first SectionEntry, 0 = plain file), +12 nameinfo (12
//!   bytes), +24 size u32, +28 attr u32, +32 filetime u64, +40
//!   reserved u32, +44 indexptr u32, +48 indexsize u32.
//!   `SectionEntry` magic 0xFFFFF6FD: +4 datatable u32, +8
//!   nextsection u32, +12 nameinfo, +24 size u32, +28 indexptr
//!   u32, +32 indexsize u32, +36 16 zero bytes.
//!   `NameEntry` magic 0xFFFFFEFB: +4 UTF-16LE name, up to 24
//!   WCHARs.  Free entries read as 0xFF bytes.
//! * `nameinfo` (12 bytes): length u16 (character count), flags
//!   u16; length <= 4 means the name is inline (4 WCHARs at +4);
//!   otherwise hash u32 at +4 and ptr u32 at +8.  When flags & 2,
//!   ptr is a NameEntry offset; otherwise ptr is a raw UTF-16LE
//!   name chunk of `length` WCHARs.
//! * Data (index block): at indexptr, indexsize bytes; records of
//!   8 bytes: compsize u16, fullsize u16, ptr u32.  Records with a
//!   zero field are skipped; the fullsizes must sum to the entry's
//!   size.  compsize == fullsize means stored raw; compsize <
//!   fullsize means compressed (with the header's compression
//!   type); compsize > fullsize is an error for that entry.
//!
//! Compression: this tool's XPRESS decoder ([`crate::xpress`],
//! [MS-XCA] XPRESS Huffman, verified against wimlib vectors) is
//! wired to compression type `XPR` — the standard reading (WIM
//! calls the same algorithm "Xpress").  `XPH` is the same family
//! but its framing is not verified from any source available here,
//! and `LZX` is a different algorithm entirely; entries under
//! either are listed with their data marked unavailable and a
//! precise reason, never silently skipped or mis-decoded.
//!
//! FTL: the reference implementation reads the IMGFS region
//! linearly — there is no logical-to-physical remap inside the
//! region walk.  The FTL/remap problem belongs to the container:
//! a raw NAND dump of an IMGFS device must first be linearised
//! (see [`crate::detect::strip_nand`]), with the standing caveat
//! that wear-levelling means physical order is not logical order,
//! so a stripped dump is best-effort.
//!
//! Verification status: the layout above is verified against the
//! reference implementation's parsing code, but there is no real
//! WM6+ image in this sandbox, so the walker is verified on
//! synthetic fixtures only.  A real image is still needed before
//! the walker can be called production-ready; until then
//! [`imgfs_status`] says so plainly.
//!
//! This module contains no device-derived data: only format
//! knowledge and code.  Records are returned as [`Json`] values in
//! exactly the Python dict shapes, so the coverage stage can embed
//! them verbatim.

use crate::model::Json;
use crate::xpress::decompress_xpress_huffman;
use std::collections::HashSet;

pub const MSFLSH50_MAGIC: &[u8] = b"MSFLSH50";
pub const MSFLSH50_OFFSET: usize = 0x200; // FTL header sits at file offset 0x200
pub const IMGFS_PARTITION_TYPE: u8 = 0x25; // MBR partition type for the IMGFS region

/// 16-byte UUID at the start of every IMGFS region.
pub const IMGFS_UUID: [u8; 16] = [
    0xf8, 0xac, 0x2c, 0x9d, 0xe3, 0xd4, 0x2b, 0x4d, 0xbd, 0x30, 0x91, 0x6e,
    0xd8, 0x4f, 0x31, 0xdc,
];

pub const IMGFS_DIR_BLOCK_MAGIC: u32 = 0x2F53_14CE;
pub const IMGFS_DIR_ENTRY_SIZE: u32 = 0x34; // 52 bytes; the header's direntsize must equal this

// compressiontype values (little-endian ASCII in the header).
pub const IMGFS_COMPRESSION_XPR: u32 = 0x0052_5058; // 'XPR\0'
pub const IMGFS_COMPRESSION_LZX: u32 = 0x005A_584C; // 'LZX\0'
pub const IMGFS_COMPRESSION_XPH: u32 = 0x0048_5058; // 'XPH\0'

// Directory-entry magics.
const MAGIC_FILE: u32 = 0xFFFF_F6FE;
const MAGIC_MODULE: u32 = 0xFFFF_FEFE;
const MAGIC_SECTION: u32 = 0xFFFF_F6FD;
const MAGIC_NAME: u32 = 0xFFFF_FEFB;
const MAGIC_FREE: u32 = 0xFFFF_FFFF;

// Sector sizes scanned for the MSFLSH50 header (reference behaviour).
const MSFLSH50_SCAN_SIZES: [usize; 8] =
    [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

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

/// True when `data` carries the MSFLSH50 header at 0x200.
pub fn is_imgfs(data: &[u8]) -> bool {
    data.len() >= MSFLSH50_OFFSET + MSFLSH50_MAGIC.len()
        && &data[MSFLSH50_OFFSET..MSFLSH50_OFFSET + MSFLSH50_MAGIC.len()]
            == MSFLSH50_MAGIC
}

/// True when an MBR partition-type list has a type-0x25 IMGFS region.
pub fn imgfs_partition_present(types: &[u8]) -> bool {
    types.contains(&IMGFS_PARTITION_TYPE)
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn u16le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}

/// Parse an MSFLSH50 FlashLayoutSector (`data` starts at it).
///
/// Returns `{"extra": [...], "regions": [...]}` where an extra
/// entry is `{"name", "start", "size"}` and a region is
/// `{"type", "type_name", "pstart", "psize", "lsize",
/// "blksectors", "blkbytes", "compact"}`.  Errors on a bad magic,
/// non-divisible size fields, or a truncated table.  The region
/// list is parsed and reported; it is not used to locate the IMGFS
/// region (see the module docstring).
pub fn parse_msflsh50(data: &[u8]) -> Result<Json, String> {
    if data.len() < 16 || &data[..8] != MSFLSH50_MAGIC {
        return Err("not an MSFLSH50 sector".into());
    }
    let extra_size = u32le(data, 8) as usize;
    let region_size = u32le(data, 12) as usize;
    if extra_size % 16 != 0 {
        return Err(format!(
            "MSFLSH50 reserved size {extra_size} is not a multiple of 16"
        ));
    }
    if region_size % 28 != 0 {
        return Err(format!(
            "MSFLSH50 region size {region_size} is not a multiple of 28"
        ));
    }
    let extra_count = extra_size / 16;
    let region_count = region_size / 28;
    let need = 16 + extra_size + region_size;
    if data.len() < need {
        return Err(format!(
            "MSFLSH50 sector truncated: needs {need} bytes, got {}",
            data.len()
        ));
    }
    let mut extras = Vec::new();
    for i in 0..extra_count {
        let off = 16 + 16 * i;
        let name_bytes = &data[off..off + 8];
        let end = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
        // Python: decode("ascii", "replace") — non-ASCII becomes U+FFFD.
        let name: String = name_bytes[..end]
            .iter()
            .map(|b| {
                if *b < 0x80 {
                    *b as char
                } else {
                    '\u{fffd}'
                }
            })
            .collect();
        extras.push(obj(vec![
            ("name", Json::Str(name)),
            ("start", int(u32le(data, off + 8) as u64)),
            ("size", int(u32le(data, off + 12) as u64)),
        ]));
    }
    let mut regions = Vec::new();
    let base = 16 + extra_size;
    for i in 0..region_count {
        let off = base + 28 * i;
        let rtype = u32le(data, off);
        let type_name = match rtype {
            0 => "xip",
            1 => "readonly",
            2 => "filesys",
            _ => "unknown",
        };
        regions.push(obj(vec![
            ("type", int(rtype as u64)),
            ("type_name", Json::str(type_name)),
            ("pstart", int(u32le(data, off + 4) as u64)),
            ("psize", int(u32le(data, off + 8) as u64)),
            ("lsize", int(u32le(data, off + 12) as u64)),
            ("blksectors", int(u32le(data, off + 16) as u64)),
            ("blkbytes", int(u32le(data, off + 20) as u64)),
            ("compact", int(u32le(data, off + 24) as u64)),
        ]));
    }
    Ok(obj(vec![
        ("extra", Json::Arr(extras)),
        ("regions", Json::Arr(regions)),
    ]))
}

/// Offset of the MSFLSH50 magic in `data`, or None.
///
/// Scans sector boundaries 512, 1024, ..., 65536 (the reference
/// behaviour) — the header is not at a fixed offset.  The fixed
/// 0x200 check ([`is_imgfs`]) stays for backward compatibility;
/// this scan is the robust one.
pub fn find_msflsh50(data: &[u8]) -> Option<usize> {
    for off in MSFLSH50_SCAN_SIZES {
        if data.len() >= off + 8 && &data[off..off + 8] == MSFLSH50_MAGIC {
            return Some(off);
        }
    }
    None
}

/// Offset of the IMGFS UUID in `data`, or None.
///
/// Scans the whole buffer (the UUID sits at the region start:
/// offset 0 for a flat image, the partition start for a
/// partitioned one).  Callers that know the partition start
/// should check there first; this is the fallback.
pub fn find_imgfs_header(data: &[u8]) -> Option<usize> {
    if data.len() < 16 {
        return None;
    }
    data.windows(16).position(|w| w == IMGFS_UUID)
}

/// Parsed imgfsheader fields (typed form of the Python dict).
#[derive(Debug, Clone)]
pub struct ImgfsHeader {
    pub direntsize: u32,
    pub chunksperblock: u32,
    pub bytesperblock: u32,
    pub bytesperchunk: u32,
    pub entriesperblock: u32,
    pub unknown_0x28: u32,
    pub compressiontype: u32,
    pub compression: &'static str,
    pub freesectorcount: u32,
    pub hiddensectorcount: u32,
}

impl ImgfsHeader {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("direntsize", int(self.direntsize as u64)),
            ("chunksperblock", int(self.chunksperblock as u64)),
            ("bytesperblock", int(self.bytesperblock as u64)),
            ("bytesperchunk", int(self.bytesperchunk as u64)),
            ("entriesperblock", int(self.entriesperblock as u64)),
            ("unknown_0x28", int(self.unknown_0x28 as u64)),
            ("compressiontype", int(self.compressiontype as u64)),
            ("compression", Json::str(self.compression)),
            ("freesectorcount", int(self.freesectorcount as u64)),
            ("hiddensectorcount", int(self.hiddensectorcount as u64)),
        ])
    }
}

/// Parse the imgfsheader at the start of an IMGFS region.
///
/// `region` starts at the UUID.  Returns the header fields plus
/// the derived `bytesperchunk` and `entriesperblock`.  Errors on
/// a bad UUID, a short header, or a direntsize other than 0x34
/// (the only size this walker understands).
pub fn parse_imgfs_header(region: &[u8]) -> Result<ImgfsHeader, String> {
    if region.len() < 0x38 || region[..16] != IMGFS_UUID {
        return Err("not an IMGFS region (bad UUID)".into());
    }
    let direntsize = u32le(region, 0x1C);
    if direntsize != IMGFS_DIR_ENTRY_SIZE {
        return Err(format!(
            "unsupported IMGFS direntsize {direntsize:#x} \
             (expected {IMGFS_DIR_ENTRY_SIZE:#x})"
        ));
    }
    let chunksperblock = u32le(region, 0x20);
    let bytesperblock = u32le(region, 0x24);
    if chunksperblock == 0
        || bytesperblock == 0
        || bytesperblock % chunksperblock != 0
    {
        return Err(format!(
            "bad IMGFS geometry: chunksperblock={chunksperblock}, \
             bytesperblock={bytesperblock}"
        ));
    }
    let compressiontype = u32le(region, 0x2C);
    Ok(ImgfsHeader {
        direntsize,
        chunksperblock,
        bytesperblock,
        bytesperchunk: bytesperblock / chunksperblock,
        entriesperblock: (bytesperblock - 8) / direntsize,
        unknown_0x28: u32le(region, 0x28),
        compressiontype,
        compression: match compressiontype {
            IMGFS_COMPRESSION_XPR => "XPR",
            IMGFS_COMPRESSION_LZX => "LZX",
            IMGFS_COMPRESSION_XPH => "XPH",
            _ => "unknown",
        },
        freesectorcount: u32le(region, 0x30),
        hiddensectorcount: u32le(region, 0x34),
    })
}

/// Decode `nchars` UTF-16LE code units, stripping NUL padding.
/// Python: `raw[:nchars*2].decode("utf-16-le", "replace")` then
/// split at the first NUL.  A truncated final byte / lone
/// surrogate becomes U+FFFD, matching "replace".
fn decode_utf16le(raw: &[u8], nchars: usize) -> String {
    let take = (nchars * 2).min(raw.len());
    let raw = &raw[..take];
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0;
    while i + 1 < raw.len() {
        units.push(u16le(raw, i));
        i += 2;
    }
    let mut text = String::from_utf16_lossy(&units);
    if i < raw.len() {
        // Odd trailing byte: Python "replace" yields one U+FFFD.
        text.push('\u{fffd}');
    }
    match text.find('\0') {
        Some(p) => text[..p].to_string(),
        None => text,
    }
}

/// Resolve a nameinfo at `entry_off + name_off` in an entry.
///
/// Returns the file/section name, following the inline / NameEntry
/// / raw-chunk forms.  Errors on an out-of-range pointer or a
/// NameEntry with a bad magic.
fn resolve_name(
    region: &[u8],
    entry_off: usize,
    name_off: usize,
) -> Result<String, String> {
    let base = entry_off + name_off;
    if base + 12 > region.len() {
        return Err(format!("nameinfo at {entry_off:#x} is out of range"));
    }
    let length = u16le(region, base) as usize;
    let flags = u16le(region, base + 2);
    if length <= 4 {
        return Ok(decode_utf16le(&region[base + 4..base + 12], 4));
    }
    let _name_hash = u32le(region, base + 4);
    let ptr = u32le(region, base + 8) as usize;
    if ptr + 4 > region.len() {
        return Err(format!("name pointer {ptr:#x} is out of range"));
    }
    if flags & 2 != 0 {
        if u32le(region, ptr) != MAGIC_NAME {
            return Err(format!(
                "NameEntry at {ptr:#x} has bad magic {:#010x}",
                u32le(region, ptr)
            ));
        }
        let end = (ptr + 4 + length * 2).min(region.len());
        return Ok(decode_utf16le(&region[ptr + 4..end], length));
    }
    let end = (ptr + length * 2).min(region.len());
    Ok(decode_utf16le(&region[ptr..end], length))
}

/// One data (index) area record.
#[derive(Debug, Clone, Copy)]
pub struct ImgfsArea {
    pub compsize: u32,
    pub fullsize: u32,
    pub ptr: u32,
}

impl ImgfsArea {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("compsize", int(self.compsize as u64)),
            ("fullsize", int(self.fullsize as u64)),
            ("ptr", int(self.ptr as u64)),
        ])
    }
}

/// Parse a data (index) block: 8-byte area records.
///
/// Each record: compsize u16, fullsize u16, ptr u32.  Records with
/// any zero field are skipped.  Errors on an out-of-range block.
fn parse_index_block(
    region: &[u8],
    indexptr: usize,
    indexsize: usize,
) -> Result<Vec<ImgfsArea>, String> {
    if indexptr == 0 || indexsize == 0 {
        return Ok(Vec::new());
    }
    if indexptr + indexsize > region.len() {
        return Err(format!(
            "index block at {indexptr:#x} (+{indexsize}) is out of range"
        ));
    }
    let mut areas = Vec::new();
    // Only whole 8-byte records; a trailing partial record is not
    // an area (indexsize is chunk-rounded, so padding can follow).
    let mut off = indexptr;
    while off + 8 <= indexptr + indexsize {
        let compsize = u16le(region, off) as u32;
        let fullsize = u16le(region, off + 2) as u32;
        let ptr = u32le(region, off + 4);
        if compsize != 0 && fullsize != 0 && ptr != 0 {
            areas.push(ImgfsArea { compsize, fullsize, ptr });
        }
        off += 8;
    }
    Ok(areas)
}

/// Warn when the index fullsizes do not sum to the entry size.
fn check_areas(
    entry_size: u32,
    areas: &[ImgfsArea],
    where_: &str,
    warnings: &mut Vec<String>,
) {
    let total: u32 = areas.iter().map(|a| a.fullsize).sum();
    if total != entry_size {
        warnings.push(format!(
            "{where_}: index fullsizes sum to {total}, entry size \
             is {entry_size}"
        ));
    }
}

/// Decompress (or copy) one data area; returns its full bytes.
///
/// Stored raw when compsize == fullsize; XPRESS-decompressed
/// when the header says XPR and compsize < fullsize; anything
/// else errors with a precise reason (XPH/LZX are not decoded
/// here).
fn decompress_area(
    region: &[u8],
    hdr: &ImgfsHeader,
    area: &ImgfsArea,
    where_: &str,
) -> Result<Vec<u8>, String> {
    let start = area.ptr as usize;
    let end = start + area.compsize as usize;
    if end > region.len() {
        return Err(format!(
            "{where_}: data area at {:#x} is truncated",
            area.ptr
        ));
    }
    let comp = &region[start..end];
    if area.compsize == area.fullsize {
        return Ok(comp.to_vec());
    }
    if area.compsize > area.fullsize {
        return Err(format!(
            "{where_}: compsize {} > fullsize {}",
            area.compsize, area.fullsize
        ));
    }
    if hdr.compressiontype == IMGFS_COMPRESSION_XPR {
        return decompress_xpress_huffman(comp, area.fullsize as usize)
            .map_err(|e| format!("{where_}: XPRESS decode failed: {e}"));
    }
    Err(format!(
        "{where_}: compression {} is not decoded by this tool \
         (XPR/XPRESS-Huffman only)",
        hdr.compression
    ))
}

/// One section record (typed form of the Python dict).
#[derive(Debug, Clone)]
pub struct ImgfsSection {
    pub offset: usize,
    pub name: String,
    pub size: u32,
    pub indexptr: u32,
    pub indexsize: u32,
    pub nextsection: u32,
    pub areas: Vec<ImgfsArea>,
    /// Present only under `include_data` (None = undecodable).
    pub data: Option<Option<Vec<u8>>>,
    pub data_error: Option<String>,
}

impl ImgfsSection {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("offset", int(self.offset as u64)),
            ("name", Json::Str(self.name.clone())),
            ("size", int(self.size as u64)),
            ("indexptr", int(self.indexptr as u64)),
            ("indexsize", int(self.indexsize as u64)),
            ("nextsection", int(self.nextsection as u64)),
            (
                "areas",
                Json::Arr(self.areas.iter().map(|a| a.to_json()).collect()),
            ),
        ];
        if let Some(data) = &self.data {
            fields.push((
                "data",
                match data {
                    Some(bytes) => Json::Str(
                        bytes.iter().map(|b| *b as char).collect(),
                    ),
                    None => Json::Null,
                },
            ));
        }
        if let Some(err) = &self.data_error {
            fields.push(("data_error", Json::Str(err.clone())));
        }
        obj(fields)
    }
}

/// Parse one SectionEntry at `off`; returns its record.
fn parse_section(
    region: &[u8],
    off: usize,
    warnings: &mut Vec<String>,
) -> Result<ImgfsSection, String> {
    if u32le(region, off) != MAGIC_SECTION {
        return Err(format!(
            "SectionEntry at {off:#x} has bad magic {:#010x}",
            u32le(region, off)
        ));
    }
    let name = resolve_name(region, off, 12)?;
    let size = u32le(region, off + 24);
    let indexptr = u32le(region, off + 28);
    let indexsize = u32le(region, off + 32);
    let nextsection = u32le(region, off + 8);
    let areas =
        parse_index_block(region, indexptr as usize, indexsize as usize)?;
    check_areas(
        size,
        &areas,
        &format!("section '{name}' at {off:#x}"),
        warnings,
    );
    Ok(ImgfsSection {
        offset: off,
        name,
        size,
        indexptr,
        indexsize,
        nextsection,
        areas,
        data: None,
        data_error: None,
    })
}

/// One file/module record (typed form of the Python dict).
#[derive(Debug, Clone)]
pub struct ImgfsFile {
    pub offset: usize,
    pub name: String,
    pub is_module: bool,
    pub size: u32,
    pub attr: u32,
    pub filetime: u64,
    pub indexptr: u32,
    pub indexsize: u32,
    pub areas: Vec<ImgfsArea>,
    pub sections: Vec<ImgfsSection>,
    /// Present only under `include_data` (None = undecodable).
    pub data: Option<Option<Vec<u8>>>,
    pub data_error: Option<String>,
}

impl ImgfsFile {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("offset", int(self.offset as u64)),
            ("name", Json::Str(self.name.clone())),
            ("is_module", Json::Bool(self.is_module)),
            ("size", int(self.size as u64)),
            ("attr", int(self.attr as u64)),
            ("filetime", int(self.filetime)),
            ("indexptr", int(self.indexptr as u64)),
            ("indexsize", int(self.indexsize as u64)),
            (
                "areas",
                Json::Arr(self.areas.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "sections",
                Json::Arr(
                    self.sections.iter().map(|s| s.to_json()).collect(),
                ),
            ),
        ];
        if let Some(data) = &self.data {
            fields.push((
                "data",
                match data {
                    Some(bytes) => Json::Str(
                        bytes.iter().map(|b| *b as char).collect(),
                    ),
                    None => Json::Null,
                },
            ));
        }
        if let Some(err) = &self.data_error {
            fields.push(("data_error", Json::Str(err.clone())));
        }
        obj(fields)
    }
}

/// The `walk_imgfs` result.
#[derive(Debug, Clone)]
pub struct ImgfsWalk {
    pub header: ImgfsHeader,
    pub files: Vec<ImgfsFile>,
    pub warnings: Vec<String>,
}

/// Walk an IMGFS region; return its file inventory.
///
/// `region` starts at the UUID.  The walk follows the directory
/// block chain from offset `bytesperblock`, parses every file
/// (and module) entry with its section list, resolves names, and
/// parses each entry's index block.  With `include_data=false`
/// (the default) only metadata is returned — the cheap pass a
/// detector/coverage stage can afford.  With `include_data=true`
/// each entry's areas are also decompressed (XPR only; XPH/LZX
/// areas are reported unavailable with a reason, never silently
/// dropped) and attached as `data` (file bytes) and per-section
/// `data`.
///
/// Entries that fail to parse are skipped with a warning, never
/// fatal to the walk — a real image may carry entries this walker
/// does not model, and one bad entry must not hide the rest.
pub fn walk_imgfs(
    region: &[u8],
    include_data: bool,
) -> Result<ImgfsWalk, String> {
    let hdr = parse_imgfs_header(region)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut files: Vec<ImgfsFile> = Vec::new();
    let bpb = hdr.bytesperblock as usize;
    let direntsize = hdr.direntsize as usize;
    let entriesperblock = hdr.entriesperblock as usize;

    // Directory block chain: magic + next at the block head.
    let mut dir_offsets: Vec<usize> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut ofs = bpb;
    while ofs != 0 {
        if seen.contains(&ofs) {
            warnings.push(format!("directory block chain loops at {ofs:#x}"));
            break;
        }
        seen.insert(ofs);
        if ofs + 8 > region.len() {
            warnings.push(format!(
                "directory block at {ofs:#x} is out of range"
            ));
            break;
        }
        if u32le(region, ofs) != IMGFS_DIR_BLOCK_MAGIC {
            warnings.push(format!(
                "directory block at {ofs:#x} has bad magic {:#010x}; \
                 chain ends here",
                u32le(region, ofs)
            ));
            break;
        }
        dir_offsets.push(ofs);
        ofs = u32le(region, ofs + 4) as usize;
    }

    for block_off in dir_offsets {
        for i in 0..entriesperblock {
            let ent_off = block_off + 8 + i * direntsize;
            if ent_off + direntsize > region.len() {
                warnings.push(format!(
                    "directory entry at {ent_off:#x} is truncated"
                ));
                break;
            }
            let magic = u32le(region, ent_off);
            if magic == MAGIC_FREE || magic == 0 {
                continue; // free/erased slot
            }
            if magic == MAGIC_NAME {
                continue; // name storage, resolved via nameinfo
            }
            if magic == MAGIC_SECTION {
                continue; // parsed via the owning file's section list
            }
            if magic != MAGIC_FILE && magic != MAGIC_MODULE {
                warnings.push(format!(
                    "directory entry at {ent_off:#x} has unknown \
                     magic {magic:#010x}; skipped"
                ));
                continue;
            }
            match parse_file_entry(
                region,
                &hdr,
                ent_off,
                magic,
                include_data,
                &mut warnings,
            ) {
                Ok(record) => files.push(record),
                Err(exc) => {
                    warnings.push(format!(
                        "directory entry at {ent_off:#x} skipped: {exc}"
                    ));
                    continue;
                }
            }
        }
    }
    Ok(ImgfsWalk { header: hdr, files, warnings })
}

fn parse_file_entry(
    region: &[u8],
    hdr: &ImgfsHeader,
    ent_off: usize,
    magic: u32,
    include_data: bool,
    warnings: &mut Vec<String>,
) -> Result<ImgfsFile, String> {
    let direntsize = hdr.direntsize as usize;
    let name = resolve_name(region, ent_off, 12)?;
    let size = u32le(region, ent_off + 24);
    let sectionlist = u32le(region, ent_off + 8) as usize;
    let indexptr = u32le(region, ent_off + 44);
    let indexsize = u32le(region, ent_off + 48);
    let areas =
        parse_index_block(region, indexptr as usize, indexsize as usize)?;
    check_areas(
        size,
        &areas,
        &format!("file '{name}' at {ent_off:#x}"),
        warnings,
    );
    let mut sections: Vec<ImgfsSection> = Vec::new();
    let mut sec_off = sectionlist;
    let mut sec_seen: HashSet<usize> = HashSet::new();
    while sec_off != 0 {
        if sec_seen.contains(&sec_off) {
            warnings.push(format!(
                "section chain loops at {sec_off:#x} for file '{name}'"
            ));
            break;
        }
        sec_seen.insert(sec_off);
        if sec_off + direntsize > region.len() {
            warnings.push(format!(
                "section at {sec_off:#x} for file '{name}' is out of range"
            ));
            break;
        }
        let section = parse_section(region, sec_off, warnings)?;
        sec_off = section.nextsection as usize;
        sections.push(section);
    }
    let mut record = ImgfsFile {
        offset: ent_off,
        name: name.clone(),
        is_module: magic == MAGIC_MODULE,
        size,
        attr: u32le(region, ent_off + 28),
        filetime: u64::from_le_bytes(
            region[ent_off + 32..ent_off + 40].try_into().unwrap(),
        ),
        indexptr,
        indexsize,
        areas,
        sections,
        data: None,
        data_error: None,
    };
    if include_data {
        // A file whose data cannot be decoded (XPH/LZX, corrupt
        // area) is still LISTED, with data=None and the reason in
        // data_error — never silently dropped from the inventory.
        let mut joined: Result<Vec<u8>, String> = Ok(Vec::new());
        for a in &record.areas {
            match decompress_area(
                region,
                hdr,
                a,
                &format!("file '{name}' at {ent_off:#x}"),
            ) {
                Ok(bytes) => {
                    if let Ok(acc) = &mut joined {
                        acc.extend_from_slice(&bytes);
                    }
                }
                Err(e) => {
                    joined = Err(e);
                    break;
                }
            }
        }
        match joined {
            Ok(bytes) => record.data = Some(Some(bytes)),
            Err(e) => {
                record.data = Some(None);
                record.data_error = Some(e);
            }
        }
        for section in &mut record.sections {
            let mut joined: Result<Vec<u8>, String> = Ok(Vec::new());
            for a in &section.areas {
                match decompress_area(
                    region,
                    hdr,
                    a,
                    &format!(
                        "section '{}' of file '{name}'",
                        section.name
                    ),
                ) {
                    Ok(bytes) => {
                        if let Ok(acc) = &mut joined {
                            acc.extend_from_slice(&bytes);
                        }
                    }
                    Err(e) => {
                        joined = Err(e);
                        break;
                    }
                }
            }
            match joined {
                Ok(bytes) => section.data = Some(Some(bytes)),
                Err(e) => {
                    section.data = Some(None);
                    section.data_error = Some(e);
                }
            }
        }
    }
    Ok(record)
}

/// Decompress and return one file's bytes by (case-insensitive) name.
///
/// Walks with `include_data=true` and returns the matching file's
/// `data`.  For a module, `data` is the PE header part only — the
/// sections are separate records; use [`walk_imgfs`] with
/// `include_data=true` to get those too.  Errors when the file is
/// absent or its data cannot be decompressed.  (Python returns
/// `None` for an undecodable file; here that is an error naming
/// the recorded reason — no in-tree caller uses this entry point.)
pub fn read_imgfs_file(region: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let result = walk_imgfs(region, true)?;
    for f in &result.files {
        if f.name.to_lowercase() == name.to_lowercase() {
            return match &f.data {
                Some(Some(bytes)) => Ok(bytes.clone()),
                _ => Err(f
                    .data_error
                    .clone()
                    .unwrap_or_else(|| "data unavailable".into())),
            };
        }
    }
    Err(format!("no IMGFS file named '{name}'"))
}

/// The status record for a detected IMGFS region.
///
/// Round 8 implemented the MSFLSH50 region parser, the IMGFS
/// directory walker and XPR (XPRESS Huffman) decompression,
/// verified against the reference implementation's layout and on
/// synthetic fixtures — but there is still no real WM6+ image in
/// this sandbox, so the walker is not yet proven against a real
/// image, and XPH/LZX-compressed entries are listed but not
/// decoded.  The record says exactly that.
///
/// (Also exposed via `detect::imgfs_status`, ported earlier; the
/// two records are identical.)
pub fn imgfs_status() -> Json {
    crate::detect::imgfs_status()
}
