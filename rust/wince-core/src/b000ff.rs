//! B000FF record-file (`.bin`) container parser — flatten to a flat
//! XIP ROM span. Ported from `formats/b000ff.py` with identical
//! semantics (golden-checked against it).
//!
//! Format (public knowledge: Microsoft Platform Builder output, as
//! documented by the CERF ROM-containers reference and the
//! `extract-wince-rom` tool): a 15-byte header (`"B000FF\n"`,
//! ImageStart, ImageLength), then records of
//! `(Address, Size, Checksum, data)`, terminated by a record with
//! Address == 0 whose Size is the kernel entry point.
//!
//! Flattening copies each block to `Address - ImageStart`; gaps are
//! unknown bytes (erased flash reads `0xFF`), filled with `0xFF` and
//! recorded, never silently zero-filled. Checksum semantics are
//! disputed between sources (byte-sum vs CRC32), so a mismatch is a
//! warning, never a refusal; both schemes are computed per block.

pub const B000FF_MAGIC: &[u8] = b"B000FF\n";
pub const HEADER_SIZE: usize = 15;
pub const BLOCK_HEADER_SIZE: usize = 12;
pub const GAP_FILL: u8 = 0xFF;
pub const MAX_IMAGE_LENGTH: u32 = 0x1000_0000;

#[derive(Debug, Clone)]
pub struct B000ffBlock {
    pub address: u32,
    pub size: u32,
    pub checksum: u32,
    pub data: Vec<u8>,
    pub checksum_bytesum_ok: bool,
    pub checksum_crc32_ok: bool,
}

impl B000ffBlock {
    pub fn end(&self) -> u64 {
        self.address as u64 + self.size as u64
    }
}

#[derive(Debug, Clone)]
pub struct B000ffContainer {
    pub image_start: u32,
    pub image_length: u32,
    pub entry_point: u32,
    pub blocks: Vec<B000ffBlock>,
    /// [(start, end)] absolute address ranges no block covers.
    pub gaps: Vec<(u64, u64)>,
    pub checksum_scheme: String,
    pub checksum_warnings: Vec<String>,
    pub trailing_padding: usize,
}

impl B000ffContainer {
    pub fn image_end(&self) -> u64 {
        self.image_start as u64 + self.image_length as u64
    }

    /// JSON-able provenance record (same shape as the Python
    /// `summary()` dict, serialised directly).
    pub fn summary_json(&self, xip_regions: Option<usize>) -> String {
        let blocks: Vec<String> = self
            .blocks
            .iter()
            .map(|b| format!("{{\"address\":\"{:#x}\",\"size\":{}}}", b.address, b.size))
            .collect();
        let gaps: Vec<String> = self
            .gaps
            .iter()
            .map(|(s, e)| format!("{{\"start\":\"{s:#x}\",\"end\":\"{e:#x}\",\"size\":{}}}", e - s))
            .collect();
        let warnings: Vec<String> = self
            .checksum_warnings
            .iter()
            .map(|w| crate::json::esc(w))
            .collect();
        let mut out = format!(
            "{{\"kind\":\"b000ff\",\"image_start\":\"{:#x}\",\"image_length\":{},\
             \"image_end\":\"{:#x}\",\"entry_point\":\"{:#x}\",\"blocks\":[{}],\
             \"gaps\":[{}],\"gap_fill\":\"{:#x}\",\"checksum_scheme\":{},\
             \"checksum_warnings\":[{}],\"trailing_padding\":{}",
            self.image_start,
            self.image_length,
            self.image_end(),
            self.entry_point,
            blocks.join(","),
            gaps.join(","),
            GAP_FILL,
            crate::json::esc(&self.checksum_scheme),
            warnings.join(","),
            self.trailing_padding,
        );
        if let Some(n) = xip_regions {
            out += &format!(",\"xip_regions\":{n}");
        }
        out + "}"
    }
}

pub fn is_b000ff(data: &[u8]) -> bool {
    data.len() >= B000FF_MAGIC.len() && &data[..B000FF_MAGIC.len()] == B000FF_MAGIC
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn checksum_bytesum(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |a, b| a.wrapping_add(*b as u32))
}

/// zlib CRC-32 (IEEE, reflected) — same value as Python `zlib.crc32`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, e) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *e = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

pub fn parse_b000ff(data: &[u8]) -> Result<B000ffContainer, String> {
    if data.len() < HEADER_SIZE || !is_b000ff(data) {
        return Err("not a B000FF container (no 'B000FF\\n' magic at offset 0)".into());
    }
    let image_start = u32le(data, 7);
    let image_length = u32le(data, 11);
    if image_length == 0 {
        return Err("B000FF ImageLength is 0".into());
    }
    if image_length > MAX_IMAGE_LENGTH {
        return Err(format!(
            "B000FF ImageLength 0x{image_length:X} exceeds the 0x{MAX_IMAGE_LENGTH:X} \
             sanity cap — refusing to allocate the flattened buffer"
        ));
    }
    let span_end = image_start as u64 + image_length as u64;

    let mut blocks: Vec<B000ffBlock> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut entry_point = 0u32;
    let mut pos = HEADER_SIZE;
    let mut seen_terminator = false;
    let mut trailing_padding = 0usize;
    while pos < data.len() {
        if pos + BLOCK_HEADER_SIZE > data.len() {
            return Err(format!("truncated B000FF record header at offset 0x{pos:X}"));
        }
        let address = u32le(data, pos);
        let size = u32le(data, pos + 4);
        let checksum = u32le(data, pos + 8);
        pos += BLOCK_HEADER_SIZE;
        if address == 0 {
            entry_point = size;
            if checksum != 0 {
                warnings.push(format!("terminator checksum is 0x{checksum:08X}, expected 0"));
            }
            seen_terminator = true;
            break;
        }
        if size == 0 {
            return Err(format!("B000FF block at 0x{address:08X} has size 0"));
        }
        if address < image_start || address as u64 + size as u64 > span_end {
            return Err(format!(
                "B000FF block at 0x{address:08X} (+0x{size:X}) lies outside the \
                 declared span 0x{image_start:08X}..0x{span_end:08X}"
            ));
        }
        if pos + size as usize > data.len() {
            return Err(format!(
                "truncated B000FF block at 0x{address:08X}: 0x{size:X} bytes \
                 declared, 0x{:X} remain in the file",
                data.len() - pos
            ));
        }
        let payload = data[pos..pos + size as usize].to_vec();
        pos += size as usize;
        blocks.push(B000ffBlock {
            address,
            size,
            checksum,
            checksum_bytesum_ok: checksum_bytesum(&payload) == checksum,
            checksum_crc32_ok: crc32(&payload) == checksum,
            data: payload,
        });
    }
    if !seen_terminator {
        return Err("B000FF file ends without a terminator record".into());
    }
    if pos < data.len() {
        let tail = &data[pos..];
        if tail.iter().any(|&b| b != 0) {
            return Err(format!("{} non-zero bytes after the B000FF terminator", tail.len()));
        }
        trailing_padding = tail.len();
    }
    if blocks.is_empty() {
        return Err("B000FF file has a terminator but no data blocks".into());
    }

    let mut covered: Vec<(u64, u64)> = blocks.iter().map(|b| (b.address as u64, b.end())).collect();
    covered.sort();
    for w in covered.windows(2) {
        let (s1, e1) = w[0];
        let (s2, _) = w[1];
        if s2 < e1 {
            return Err(format!(
                "B000FF blocks overlap: 0x{s1:08X}..0x{e1:08X} and a block \
                 starting at 0x{s2:08X}"
            ));
        }
    }

    let mut gaps: Vec<(u64, u64)> = Vec::new();
    let mut cursor = image_start as u64;
    for &(start, end) in &covered {
        if start > cursor {
            gaps.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < span_end {
        gaps.push((cursor, span_end));
    }

    if covered[0].0 != image_start as u64 {
        warnings.push(format!(
            "first block starts at 0x{:08X}, not at ImageStart 0x{image_start:08X} (leading gap)",
            covered[0].0
        ));
    }
    if covered[covered.len() - 1].1 != span_end {
        warnings.push(format!(
            "last block ends at 0x{:08X}, not at ImageStart+ImageLength \
             0x{span_end:08X} (trailing gap)",
            covered[covered.len() - 1].1
        ));
    }
    if !(image_start as u64 <= entry_point as u64 && (entry_point as u64) < span_end) {
        warnings.push(format!(
            "entry point 0x{entry_point:08X} lies outside the declared span \
             0x{image_start:08X}..0x{span_end:08X}"
        ));
    }

    let n_bytesum = blocks.iter().filter(|b| b.checksum_bytesum_ok).count();
    let n_crc32 = blocks.iter().filter(|b| b.checksum_crc32_ok).count();
    let scheme = if n_bytesum == blocks.len() && n_crc32 == blocks.len() {
        "both"
    } else if n_bytesum == blocks.len() {
        "bytesum"
    } else if n_crc32 == blocks.len() {
        "crc32"
    } else if n_bytesum > 0 || n_crc32 > 0 {
        warnings.push(format!(
            "checksum scheme mixed: {n_bytesum}/{} blocks match the byte-sum \
             rule, {n_crc32}/{} match CRC32",
            blocks.len(),
            blocks.len()
        ));
        "mixed"
    } else {
        warnings.push(
            "no block checksum matches either rule (byte-sum or CRC32); \
             checksums treated as unverified, file accepted on structure"
                .into(),
        );
        "unverified"
    };
    for b in &blocks {
        if !b.checksum_bytesum_ok && !b.checksum_crc32_ok {
            warnings.push(format!(
                "block at 0x{:08X} (0x{:X} bytes): checksum 0x{:08X} matches \
                 neither the byte-sum nor the CRC32 rule",
                b.address, b.size, b.checksum
            ));
        }
    }

    Ok(B000ffContainer {
        image_start,
        image_length,
        entry_point,
        blocks,
        gaps,
        checksum_scheme: scheme.into(),
        checksum_warnings: warnings,
        trailing_padding,
    })
}

/// Unwrap a B000FF container to (flat XIP span, container). Gaps are
/// filled with `0xFF` (erased flash) and recorded on the container.
pub fn flatten_b000ff(data: &[u8]) -> Result<(Vec<u8>, B000ffContainer), String> {
    let container = parse_b000ff(data)?;
    let mut flat = vec![GAP_FILL; container.image_length as usize];
    for block in &container.blocks {
        let off = (block.address - container.image_start) as usize;
        flat[off..off + block.size as usize].copy_from_slice(&block.data);
    }
    Ok((flat, container))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn flatten_roundtrip_with_gap() {
        let mut data = Vec::new();
        data.extend_from_slice(B000FF_MAGIC);
        data.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        data.extend_from_slice(&0x20u32.to_le_bytes());
        // block at +0, 4 bytes, bytesum checksum
        data.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&10u32.to_le_bytes()); // 1+2+3+4
        data.extend_from_slice(&[1, 2, 3, 4]);
        // terminator, entry = image_start
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        let (flat, c) = flatten_b000ff(&data).unwrap();
        assert_eq!(flat.len(), 0x20);
        assert_eq!(&flat[..4], &[1, 2, 3, 4]);
        assert!(flat[4..].iter().all(|&b| b == 0xFF));
        assert_eq!(c.gaps, vec![(0x8000_0004, 0x8000_0020)]);
        assert_eq!(c.checksum_scheme, "bytesum");
    }
}
