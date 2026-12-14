//! Pure-Rust FAT12/16/32 reader: port of `formats/fat.py`.
//! File-backed with explicit seeks, so a multi-GB image is never
//! loaded whole; only boot/FAT sectors and file contents are read.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub type FatResult<T> = Result<T, String>;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;

fn eoc(fat_type: u32) -> u32 {
    match fat_type {
        12 => 0xFF8,
        16 => 0xFFF8,
        _ => 0x0FFF_FFF8,
    }
}
fn bad(fat_type: u32) -> u32 {
    match fat_type {
        12 => 0xFF7,
        16 => 0xFFF7,
        _ => 0x0FFF_FFF7,
    }
}

/// Python `datetime(y, mo, d)` validity: month lengths + leap
/// years (e.g. Feb 29 on a non-leap year is invalid, not a date).
pub fn valid_ymd(y: u32, mo: u32, d: u32) -> bool {
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let month_days = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    d >= 1 && d <= month_days
}

/// `fat_datetime`: (year, month, day, hour, minute, second).
pub fn fat_datetime(date_word: u16, time_word: u16) -> Option<(u32, u32, u32, u32, u32, u32)> {
    if date_word == 0 || time_word == 0 {
        return None;
    }
    let (y, mo, d) = (
        1980 + ((date_word >> 9) & 0x7F) as u32,
        ((date_word >> 5) & 0x0F) as u32,
        (date_word & 0x1F) as u32,
    );
    let (h, mi, s) = (
        ((time_word >> 11) & 0x1F) as u32,
        ((time_word >> 5) & 0x3F) as u32,
        ((time_word & 0x1F) * 2) as u32,
    );
    if !valid_ymd(y, mo, d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some((y, mo, d, h, mi, s))
}

fn lfn_checksum_of(short_name_11: &[u8]) -> u8 {
    let mut total: u32 = 0;
    for b in short_name_11 {
        total = (((total & 1) << 7) | (total >> 1)) + *b as u32;
        total &= 0xFF;
    }
    total as u8
}

fn ascii_replace(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| if *b < 0x80 { *b as char } else { '\u{fffd}' })
        .collect()
}

fn short_name(raw: &[u8]) -> String {
    let name = ascii_replace(&raw[..8]).trim_end().to_string();
    let ext = ascii_replace(&raw[8..11]).trim_end().to_string();
    if ext.is_empty() {
        name
    } else {
        format!("{name}.{ext}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbrPartition {
    pub index: usize,
    pub type_code: u8,
    pub lba_start: u32,
    pub sectors: u32,
    pub bootable: bool,
}

impl MbrPartition {
    pub fn offset_bytes(&self) -> u64 {
        self.lba_start as u64 * 512
    }
    pub fn size_bytes(&self) -> u64 {
        self.sectors as u64 * 512
    }
}

/// `parse_mbr_partitions(path)`.
pub fn parse_mbr_partitions(path: &str) -> FatResult<Vec<MbrPartition>> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut mbr = [0u8; 512];
    let n = f.read(&mut mbr).map_err(|e| e.to_string())?;
    if n < 512 || mbr[510..512] != [0x55, 0xAA] {
        return Err("not an MBR image (missing 0x55AA signature)".into());
    }
    let mut parts = Vec::new();
    for i in 0..4 {
        let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
        let ptype = e[4];
        let lba = u32::from_le_bytes(e[8..12].try_into().unwrap());
        let sectors = u32::from_le_bytes(e[12..16].try_into().unwrap());
        if ptype == 0 && lba == 0 && sectors == 0 {
            continue;
        }
        parts.push(MbrPartition {
            index: i,
            type_code: ptype,
            lba_start: lba,
            sectors,
            bootable: e[0] & 0x80 != 0,
        });
    }
    Ok(parts)
}

#[derive(Debug, Clone)]
pub struct BootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub reserved_sectors: u32,
    pub num_fats: u32,
    pub root_entry_count: u32,
    pub total_sectors: u64,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub volume_label: String,
    pub fs_type: String,
    pub fat_type: u32,
    pub cluster_count: u64,
}

impl BootSector {
    pub fn cluster_size(&self) -> u32 {
        self.bytes_per_sector * self.sectors_per_cluster
    }
    pub fn root_dir_sectors(&self) -> u32 {
        (self.root_entry_count * 32 + self.bytes_per_sector - 1) / self.bytes_per_sector
    }
    pub fn first_data_sector(&self) -> u64 {
        self.reserved_sectors as u64
            + self.num_fats as u64 * self.fat_size_sectors as u64
            + self.root_dir_sectors() as u64
    }
    pub fn cluster_to_sector(&self, cluster: u32) -> u64 {
        self.first_data_sector() + (cluster as u64 - 2) * self.sectors_per_cluster as u64
    }
}

#[derive(Debug, Clone)]
pub struct FatEntry {
    pub path: String,
    pub name: String,
    pub short_name: String,
    pub is_dir: bool,
    pub size: u32,
    pub first_cluster: u32,
    pub attributes: u8,
    pub created: Option<(u32, u32, u32, u32, u32, u32)>,
    pub accessed: Option<(u32, u32, u32)>,
    pub modified: Option<(u32, u32, u32, u32, u32, u32)>,
    pub partition_index: i64,
    pub volume_offset: u64,
}

pub struct FatVolume {
    f: File,
    pub offset: u64,
    pub partition_index: i64,
    pub boot: BootSector,
    fat_cache: HashMap<u32, Vec<u8>>,
}

impl FatVolume {
    pub fn open(path: &str, offset: u64, partition_index: i64) -> FatResult<Self> {
        let f = File::open(path).map_err(|e| e.to_string())?;
        let mut vol = FatVolume {
            f,
            offset,
            partition_index,
            boot: BootSector {
                bytes_per_sector: 512,
                sectors_per_cluster: 1,
                reserved_sectors: 0,
                num_fats: 0,
                root_entry_count: 0,
                total_sectors: 0,
                fat_size_sectors: 0,
                root_cluster: 0,
                volume_label: String::new(),
                fs_type: String::new(),
                fat_type: 0,
                cluster_count: 0,
            },
            fat_cache: HashMap::new(),
        };
        vol.boot = vol.parse_boot_sector()?;
        Ok(vol)
    }

    fn read_at(&mut self, volume_offset: u64, length: usize) -> FatResult<Vec<u8>> {
        self.f
            .seek(SeekFrom::Start(self.offset + volume_offset))
            .map_err(|e| e.to_string())?;
        let mut data = vec![0u8; length];
        self.f.read_exact(&mut data).map_err(|_| {
            format!(
                "short read at volume offset {volume_offset:#x}: wanted {length}"
            )
        })?;
        Ok(data)
    }

    fn sector(&mut self, sector: u64) -> FatResult<Vec<u8>> {
        let bps = self.boot.bytes_per_sector as u64;
        self.read_at(sector * bps, bps as usize)
    }

    fn parse_boot_sector(&mut self) -> FatResult<BootSector> {
        let bs = self.read_at(0, 512)?;
        if bs[510..512] != [0x55, 0xAA] {
            return Err("missing boot-sector signature 0x55AA".into());
        }
        let u16le = |o: usize| u16::from_le_bytes(bs[o..o + 2].try_into().unwrap()) as u32;
        let u32le = |o: usize| u32::from_le_bytes(bs[o..o + 4].try_into().unwrap());
        let bps = u16le(11);
        if bps == 0 || bps & (bps - 1) != 0 {
            return Err(format!("implausible bytes-per-sector {bps}"));
        }
        let spc = bs[13] as u32;
        if spc == 0 || spc & (spc - 1) != 0 {
            return Err(format!("implausible sectors-per-cluster {spc}"));
        }
        let reserved = u16le(14);
        let nfats = bs[16] as u32;
        let root_entries = u16le(17);
        let total = {
            let t16 = u16le(19);
            if t16 != 0 {
                t16 as u64
            } else {
                u32le(32) as u64
            }
        };
        let fat16 = u16le(22);
        let fat32 = u32le(36);
        let fat_size = if fat16 != 0 { fat16 } else { fat32 };
        let root_cluster = if fat32 != 0 { u32le(44) } else { 0 };
        if total == 0 || fat_size == 0 || nfats == 0 || reserved == 0 {
            return Err("boot sector has zero geometry fields".into());
        }
        let root_sectors = (root_entries * 32 + bps - 1) / bps;
        let data_sectors =
            total as i64 - (reserved + nfats * fat_size + root_sectors) as i64;
        let clusters = (data_sectors / spc as i64).max(0) as u64;
        let fat_type = if clusters < 4085 {
            12
        } else if clusters < 65525 {
            16
        } else {
            32
        };
        let (label, fs_type) = if fat_type == 32 {
            (
                ascii_replace(&bs[71..82]).trim().to_string(),
                ascii_replace(&bs[82..90]).trim().to_string(),
            )
        } else {
            (
                ascii_replace(&bs[43..54]).trim().to_string(),
                ascii_replace(&bs[54..62]).trim().to_string(),
            )
        };
        Ok(BootSector {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            reserved_sectors: reserved,
            num_fats: nfats,
            root_entry_count: root_entries,
            total_sectors: total,
            fat_size_sectors: fat_size,
            root_cluster,
            volume_label: label,
            fs_type,
            fat_type,
            cluster_count: clusters,
        })
    }

    fn fat_sector(&mut self, idx: u32) -> FatResult<Vec<u8>> {
        if let Some(s) = self.fat_cache.get(&idx) {
            return Ok(s.clone());
        }
        let sec = self.boot.reserved_sectors as u64 + idx as u64;
        let data = self.sector(sec)?;
        self.fat_cache.insert(idx, data.clone());
        Ok(data)
    }

    pub fn fat_entry(&mut self, cluster: u32) -> FatResult<u32> {
        let bps = self.boot.bytes_per_sector;
        match self.boot.fat_type {
            12 => {
                let byte_off = cluster + cluster / 2;
                let sec = byte_off / bps;
                let off = (byte_off % bps) as usize;
                let raw = self.fat_sector(sec)?;
                let val = if off == bps as usize - 1 {
                    let nxt = self.fat_sector(sec + 1)?;
                    raw[off] as u32 | ((nxt[0] as u32) << 8)
                } else {
                    raw[off] as u32 | ((raw[off + 1] as u32) << 8)
                };
                Ok(if cluster & 1 == 1 {
                    (val >> 4) & 0xFFF
                } else {
                    val & 0xFFF
                })
            }
            16 => {
                let byte_off = cluster * 2;
                let raw = self.fat_sector(byte_off / bps)?;
                let off = (byte_off % bps) as usize;
                Ok(u16::from_le_bytes(raw[off..off + 2].try_into().unwrap()) as u32)
            }
            _ => {
                let byte_off = cluster * 4;
                let raw = self.fat_sector(byte_off / bps)?;
                let off = (byte_off % bps) as usize;
                Ok(u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) & 0x0FFF_FFFF)
            }
        }
    }

    pub fn cluster_chain(&mut self, first: u32) -> FatResult<Vec<u32>> {
        if first < 2 {
            return Ok(Vec::new());
        }
        let mut chain = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut cur = first;
        let eoc = eoc(self.boot.fat_type);
        while cur >= 2 && cur < eoc {
            if !seen.insert(cur) {
                return Err(format!("cluster chain loops at cluster {cur}"));
            }
            chain.push(cur);
            let nxt = self.fat_entry(cur)?;
            if nxt == 0 || nxt >= eoc || nxt == bad(self.boot.fat_type) {
                break;
            }
            cur = nxt;
            if chain.len() as u64 > self.boot.cluster_count + 1 {
                return Err("cluster chain longer than volume".into());
            }
        }
        Ok(chain)
    }

    pub fn read_cluster(&mut self, cluster: u32) -> FatResult<Vec<u8>> {
        let sec = self.boot.cluster_to_sector(cluster);
        self.read_at(
            sec * self.boot.bytes_per_sector as u64,
            self.boot.cluster_size() as usize,
        )
    }

    pub fn read_clusters(&mut self, chain: &[u32]) -> FatResult<Vec<u8>> {
        let mut out = Vec::new();
        for c in chain {
            out.extend_from_slice(&self.read_cluster(*c)?);
        }
        Ok(out)
    }

    fn parse_dir_entries(&self, raw: &[u8], parent_path: &str) -> Vec<FatEntry> {
        let mut entries = Vec::new();
        let mut lfn_parts: std::collections::BTreeMap<u8, String> = Default::default();
        let mut lfn_checksum: Option<u8> = None;
        let mut lfn_seq_ok = true;
        let mut i = 0;
        while i + 32 <= raw.len() {
            let rec = &raw[i..i + 32];
            i += 32;
            let first = rec[0];
            if first == 0x00 {
                break;
            }
            if first == 0xE5 {
                lfn_parts.clear();
                lfn_checksum = None;
                lfn_seq_ok = true;
                continue;
            }
            let attr = rec[11];
            if attr == ATTR_LFN {
                let seq = rec[0] & 0x1F;
                if rec[0] & 0x40 != 0 {
                    lfn_parts.clear();
                    lfn_seq_ok = true;
                    lfn_checksum = Some(rec[13]);
                }
                let mut chunk = Vec::with_capacity(26);
                chunk.extend_from_slice(&rec[1..11]);
                chunk.extend_from_slice(&rec[14..26]);
                chunk.extend_from_slice(&rec[28..32]);
                let units: Vec<u16> = chunk
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let text = String::from_utf16_lossy(&units);
                let text = text
                    .split('\0')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('\u{ffff}')
                    .to_string();
                lfn_parts.insert(seq, text);
                continue;
            }
            let short_raw = &rec[0..11];
            let short = short_name(short_raw);
            if short == "." || short == ".." || attr & ATTR_VOLUME_ID != 0 {
                lfn_parts.clear();
                lfn_checksum = None;
                continue;
            }
            let mut name = short.clone();
            if !lfn_parts.is_empty() {
                if let Some(cs) = lfn_checksum {
                    if lfn_checksum_of(short_raw) == cs && lfn_seq_ok {
                        let ordered: String = lfn_parts.values().cloned().collect();
                        if !ordered.is_empty() {
                            name = ordered;
                        }
                    }
                }
            }
            lfn_parts.clear();
            lfn_checksum = None;
            lfn_seq_ok = true;
            let is_dir = attr & ATTR_DIRECTORY != 0;
            let u16le = |o: usize| u16::from_le_bytes(rec[o..o + 2].try_into().unwrap());
            let mut first_cluster = u16le(26) as u32;
            if self.boot.fat_type == 32 {
                first_cluster |= (u16le(20) as u32) << 16;
            }
            let size = u32::from_le_bytes(rec[28..32].try_into().unwrap());
            let adate = u16le(18);
            let accessed = if adate != 0 {
                let (y, mo, d) = (
                    1980 + ((adate >> 9) & 0x7F) as u32,
                    ((adate >> 5) & 0x0F) as u32,
                    (adate & 0x1F) as u32,
                );
                if valid_ymd(y, mo, d) {
                    Some((y, mo, d))
                } else {
                    None
                }
            } else {
                None
            };
            let path = if parent_path != "\\" {
                format!("{}\\{}", parent_path.trim_end_matches('\\'), name)
            } else {
                format!("\\{name}")
            };
            entries.push(FatEntry {
                path,
                name,
                short_name: short,
                is_dir,
                size: if is_dir { 0 } else { size },
                first_cluster,
                attributes: attr,
                created: fat_datetime(u16le(14), u16le(16)),
                accessed,
                modified: fat_datetime(u16le(22), u16le(24)),
                partition_index: self.partition_index,
                volume_offset: self.offset,
            });
        }
        entries
    }

    fn list_dir_cluster(&mut self, first_cluster: u32, parent_path: &str) -> FatResult<Vec<FatEntry>> {
        if first_cluster < 2 {
            return Ok(Vec::new());
        }
        let chain = self.cluster_chain(first_cluster)?;
        let raw = self.read_clusters(&chain)?;
        Ok(self.parse_dir_entries(&raw, parent_path))
    }

    pub fn list_root(&mut self) -> FatResult<Vec<FatEntry>> {
        if self.boot.fat_type == 32 {
            let rc = self.boot.root_cluster;
            return self.list_dir_cluster(rc, "\\");
        }
        let start = self.boot.reserved_sectors as u64
            + self.boot.num_fats as u64 * self.boot.fat_size_sectors as u64;
        let raw = self.read_at(
            start * self.boot.bytes_per_sector as u64,
            (self.boot.root_dir_sectors() * self.boot.bytes_per_sector) as usize,
        )?;
        Ok(self.parse_dir_entries(&raw, "\\"))
    }

    /// Depth-first walk in the Python order (children before the
    /// remaining siblings).
    pub fn walk(&mut self) -> FatResult<Vec<FatEntry>> {
        let mut out = Vec::new();
        let mut pending: Vec<FatEntry> = self.list_root()?;
        while !pending.is_empty() {
            let entry = pending.remove(0);
            let is_dir = entry.is_dir && entry.first_cluster >= 2;
            let (fc, path) = (entry.first_cluster, entry.path.clone());
            out.push(entry);
            if is_dir {
                if let Ok(children) = self.list_dir_cluster(fc, &path) {
                    let mut next = children;
                    next.extend(pending);
                    pending = next;
                }
            }
        }
        Ok(out)
    }

    pub fn read_file(&mut self, entry: &FatEntry) -> FatResult<Vec<u8>> {
        if entry.is_dir {
            return Err(format!("{}: is a directory", entry.path));
        }
        if entry.size == 0 || entry.first_cluster < 2 {
            return Ok(Vec::new());
        }
        let chain = self.cluster_chain(entry.first_cluster)?;
        let mut data = self.read_clusters(&chain)?;
        data.truncate(entry.size as usize);
        Ok(data)
    }
}
