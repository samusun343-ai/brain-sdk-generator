//! PE32 parser: Rust port of `formats/pe.py` (stage 1).
//!
//! Semantics are kept identical to the Python original, including
//! the counting rules: only non-zero EAT slots are exports, an RVA
//! inside the export directory range is a forwarder string, import
//! thunks come from the Import Lookup Table with the high bit
//! marking ordinal imports. Where Python would raise `struct.error`
//! on a truncated table read, this port returns `PEError` instead;
//! well-formed modules parse identically (golden-checked against
//! the Python parser on every ROM module of the input image).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PEError(pub String);

impl std::fmt::Display for PEError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for PEError {}

type Result<T> = std::result::Result<T, PEError>;

fn err<T>(msg: &str) -> Result<T> {
    Err(PEError(msg.to_string()))
}

pub const IMAGE_FILE_MACHINE_THUMB: u16 = 0x01C2;
pub const IMAGE_FILE_MACHINE_ARM: u16 = 0x01C0;
pub const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;

/// COFF name for a machine value, or the hex value when unknown.
pub fn machine_name(machine: u16) -> String {
    let name = match machine {
        0x014C => "IMAGE_FILE_MACHINE_I386",
        0x0162 => "IMAGE_FILE_MACHINE_R3000",
        0x0166 => "IMAGE_FILE_MACHINE_R4000",
        0x0168 => "IMAGE_FILE_MACHINE_R10000",
        0x0169 => "IMAGE_FILE_MACHINE_WCEMIPSV2",
        0x01A2 => "IMAGE_FILE_MACHINE_SH3",
        0x01A3 => "IMAGE_FILE_MACHINE_SH3DSP",
        0x01A6 => "IMAGE_FILE_MACHINE_SH4",
        0x01C0 => "IMAGE_FILE_MACHINE_ARM",
        0x01C2 => "IMAGE_FILE_MACHINE_THUMB",
        0x01C4 => "IMAGE_FILE_MACHINE_ARMNT",
        0x0266 => "IMAGE_FILE_MACHINE_MIPS16",
        0x0366 => "IMAGE_FILE_MACHINE_MIPSFPU",
        0x0466 => "IMAGE_FILE_MACHINE_MIPSFPU16",
        _ => return format!("0x{machine:04X}"),
    };
    name.to_string()
}

const PE32_MAGIC: u16 = 0x10B;
const DD_EXPORT: usize = 0;
const DD_IMPORT: usize = 1;
const DD_RESOURCE: usize = 2;
const DD_DEBUG: usize = 6;

/// One real export: a NON-ZERO EAT slot (holes excluded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarder: Option<String>,
}

impl Export {
    pub fn is_forwarder(&self) -> bool {
        self.forwarder.is_some()
    }
    pub fn is_named(&self) -> bool {
        self.name.is_some()
    }
}

/// One imported function (by name or by ordinal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u32>,
    pub hint: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PEFile {
    pub machine: u16,
    pub characteristics: u16,
    pub timestamp: u32,
    pub image_base: u32,
    pub entry_rva: u32,
    pub subsystem: u16,
    pub subsystem_major: u16,
    pub subsystem_minor: u16,
    pub image_major: u16,
    pub image_minor: u16,
    pub sections: Vec<Section>,
    pub exports: Vec<Export>,
    pub export_base: u32,
    pub export_dll_name: String,
    pub imports: Vec<Import>,
    pub has_resources: bool,
    pub has_debug: bool,
    pub data_directories: Vec<(u32, u32)>,
}

impl PEFile {
    pub fn export_count(&self) -> usize {
        self.exports.len()
    }
    pub fn named_count(&self) -> usize {
        self.exports.iter().filter(|e| e.name.is_some()).count()
    }
    pub fn ordinal_only_count(&self) -> usize {
        self.exports.iter().filter(|e| e.name.is_none()).count()
    }
    pub fn forwarder_count(&self) -> usize {
        self.exports
            .iter()
            .filter(|e| e.forwarder.is_some())
            .count()
    }

    /// File offset for an RVA, or None if unmapped.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.raw_size.max(s.virtual_size);
            if s.virtual_address <= rva && rva < s.virtual_address.wrapping_add(span) {
                return Some((s.raw_offset + (rva - s.virtual_address)) as usize);
            }
        }
        None
    }

    pub fn read_at_rva<'a>(&self, data: &'a [u8], rva: u32, size: usize) -> Result<&'a [u8]> {
        let off = self
            .rva_to_offset(rva)
            .ok_or_else(|| PEError(format!("RVA {rva:#x} not mapped to any section")))?;
        let end = off.saturating_add(size).min(data.len());
        if off > data.len() {
            return err("RVA offset past end of file");
        }
        Ok(&data[off..end])
    }

    pub fn read_cstring_at_rva(&self, data: &[u8], rva: u32, maxlen: usize) -> Result<String> {
        let off = self
            .rva_to_offset(rva)
            .ok_or_else(|| PEError(format!("RVA {rva:#x} not mapped to any section")))?;
        if off >= data.len() {
            return err("string offset past end of file");
        }
        let limit = off.saturating_add(maxlen).min(data.len());
        match data[off..limit].iter().position(|&b| b == 0) {
            Some(p) => Ok(ascii_replace(&data[off..off + p])),
            None => err(&format!("unterminated string at RVA {rva:#x}")),
        }
    }
}

/// Python `bytes.decode("ascii", "replace")`: non-ASCII bytes become
/// U+FFFD, one per byte.
pub fn ascii_replace(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
        .collect()
}

fn u16_at(data: &[u8], off: usize) -> Result<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| PEError(format!("truncated read at {off:#x}")))
}

fn u32_at(data: &[u8], off: usize) -> Result<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| PEError(format!("truncated read at {off:#x}")))
}

/// Parse PE32 bytes. Errors on malformed input, mirroring pe.py.
pub fn parse_pe(data: &[u8]) -> Result<PEFile> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return err("not a PE file (missing MZ signature)");
    }
    let pe_off = u32_at(data, 0x3C)? as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return err("not a PE file (missing PE signature)");
    }
    let coff = pe_off + 4;
    let machine = u16_at(data, coff)?;
    let n_sections = u16_at(data, coff + 2)? as usize;
    let timestamp = u32_at(data, coff + 4)?;
    let characteristics = u16_at(data, coff + 18)?;
    let opt_size = u16_at(data, coff + 16)? as usize;
    let opt = coff + 20;
    if opt + opt_size > data.len() || opt_size < 96 {
        return err("truncated optional header");
    }
    let magic = u16_at(data, opt)?;
    if magic != PE32_MAGIC {
        return err(&format!(
            "not a PE32 image (optional-header magic {magic:#x}; PE32+ is not a WinCE module)"
        ));
    }

    let entry_rva = u32_at(data, opt + 16)?;
    let image_base = u32_at(data, opt + 28)?;
    let image_major = u16_at(data, opt + 44)?;
    let image_minor = u16_at(data, opt + 46)?;
    let subsystem_major = u16_at(data, opt + 48)?;
    let subsystem_minor = u16_at(data, opt + 50)?;
    let subsystem = u16_at(data, opt + 68)?;
    let n_dirs = u32_at(data, opt + 92)? as usize;
    let dd_off = opt + 96;
    let mut directories: Vec<(u32, u32)> = Vec::new();
    for i in 0..n_dirs.min(16) {
        if dd_off + 8 * i + 8 > data.len() {
            break;
        }
        directories.push((
            u32_at(data, dd_off + 8 * i)?,
            u32_at(data, dd_off + 8 * i + 4)?,
        ));
    }
    while directories.len() < 16 {
        directories.push((0, 0));
    }

    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..n_sections {
        let o = sec_off + 40 * i;
        if o + 40 > data.len() {
            return err("truncated section table");
        }
        let raw_name = &data[o..o + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = ascii_replace(&raw_name[..name_end]);
        sections.push(Section {
            name,
            virtual_size: u32_at(data, o + 8)?,
            virtual_address: u32_at(data, o + 12)?,
            raw_size: u32_at(data, o + 16)?,
            raw_offset: u32_at(data, o + 20)?,
            characteristics: u32_at(data, o + 36)?,
        });
    }

    let mut pe = PEFile {
        machine,
        characteristics,
        timestamp,
        image_base,
        entry_rva,
        subsystem,
        subsystem_major,
        subsystem_minor,
        image_major,
        image_minor,
        sections,
        exports: Vec::new(),
        export_base: 1,
        export_dll_name: String::new(),
        imports: Vec::new(),
        has_resources: directories[DD_RESOURCE] != (0, 0),
        has_debug: directories[DD_DEBUG] != (0, 0),
        data_directories: directories,
    };
    parse_exports(data, &mut pe)?;
    parse_imports(data, &mut pe)?;
    Ok(pe)
}

fn parse_exports(data: &[u8], pe: &mut PEFile) -> Result<()> {
    let (exp_rva, exp_size) = pe.data_directories[DD_EXPORT];
    if exp_rva == 0 {
        return Ok(());
    }
    let off = pe
        .rva_to_offset(exp_rva)
        .ok_or_else(|| PEError("export directory RVA not mapped".into()))?;
    if off + 40 > data.len() {
        return err("truncated export directory");
    }
    let dll_name_rva = u32_at(data, off + 12)?;
    let base = u32_at(data, off + 16)?;
    let n_funcs = u32_at(data, off + 20)? as usize;
    let n_names = u32_at(data, off + 24)? as usize;
    let eat_rva = u32_at(data, off + 28)?;
    let enpt_rva = u32_at(data, off + 32)?;
    let eot_rva = u32_at(data, off + 36)?;
    pe.export_base = base;
    pe.export_dll_name = pe
        .read_cstring_at_rva(data, dll_name_rva, 512)
        .unwrap_or_default();

    // Name -> EAT index (via the ordinal table).
    let mut name_by_index: std::collections::HashMap<u16, String> = Default::default();
    for i in 0..n_names {
        let enpt_off = pe
            .rva_to_offset(enpt_rva)
            .ok_or_else(|| PEError("export name table RVA not mapped".into()))?;
        let name_rva = u32_at(data, enpt_off + 4 * i)?;
        let eot_off = pe
            .rva_to_offset(eot_rva)
            .ok_or_else(|| PEError("export ordinal table RVA not mapped".into()))?;
        let ord_idx = u16_at(data, eot_off + 2 * i)?;
        name_by_index.insert(ord_idx, pe.read_cstring_at_rva(data, name_rva, 512)?);
    }

    for i in 0..n_funcs {
        let eat_off = match pe.rva_to_offset(eat_rva) {
            Some(o) => o,
            None => break,
        };
        let rva = u32_at(data, eat_off + 4 * i)?;
        if rva == 0 {
            continue; // HOLE in the ordinal range: not an export.
        }
        let forwarder = if exp_rva <= rva && rva < exp_rva.wrapping_add(exp_size) {
            Some(pe.read_cstring_at_rva(data, rva, 512).unwrap_or_default())
        } else {
            None
        };
        pe.exports.push(Export {
            ordinal: base + i as u32,
            name: name_by_index.get(&(i as u16)).cloned(),
            rva,
            forwarder,
        });
    }
    pe.exports.sort_by_key(|e| e.ordinal);
    Ok(())
}

fn parse_imports(data: &[u8], pe: &mut PEFile) -> Result<()> {
    let (imp_rva, _) = pe.data_directories[DD_IMPORT];
    if imp_rva == 0 {
        return Ok(());
    }
    let off = match pe.rva_to_offset(imp_rva) {
        Some(o) => o,
        None => return Ok(()),
    };
    let mut idx = 0usize;
    loop {
        let d_off = off + 20 * idx;
        if d_off + 20 > data.len() {
            break;
        }
        let ilt_rva = u32_at(data, d_off)?;
        let dll_rva = u32_at(data, d_off + 12)?;
        idx += 1;
        if ilt_rva == 0 && dll_rva == 0 {
            break;
        }
        let dll = match pe.read_cstring_at_rva(data, dll_rva, 512) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let thunk_off = match pe.rva_to_offset(ilt_rva) {
            Some(o) => o,
            None => continue,
        };
        let mut j = 0usize;
        loop {
            let t_off = thunk_off + 4 * j;
            if t_off + 4 > data.len() {
                break;
            }
            let thunk = u32_at(data, t_off)?;
            j += 1;
            if thunk == 0 {
                break;
            }
            if thunk & 0x8000_0000 != 0 {
                pe.imports.push(Import {
                    dll: dll.clone(),
                    name: None,
                    ordinal: Some(thunk & 0xFFFF),
                    hint: 0,
                });
            } else {
                let hn_off = match pe.rva_to_offset(thunk & 0x7FFF_FFFF) {
                    Some(o) if o + 2 <= data.len() => o,
                    _ => continue,
                };
                let hint = u16_at(data, hn_off)?;
                let limit = (hn_off + 258).min(data.len());
                let name_bytes = &data[hn_off + 2..limit];
                match name_bytes.iter().position(|&b| b == 0) {
                    Some(p) => pe.imports.push(Import {
                        dll: dll.clone(),
                        name: Some(ascii_replace(&name_bytes[..p])),
                        ordinal: None,
                        hint,
                    }),
                    None => continue,
                }
            }
        }
    }
    Ok(())
}
