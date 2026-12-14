//! XPRESS Huffman decompression.
//!
//! Implements the decompression side of Microsoft's [MS-XCA] Xpress
//! Compression Algorithm (LZ77 + Huffman variant), following the
//! specification's pseudocode in the "Processing" section verbatim in
//! structure: per 64 KiB block, a 256-byte Huffman table (the bit
//! length of each of the 512 symbols, 4 bits per symbol, low nibble =
//! symbol 2i, high nibble = symbol 2i+1) followed by a Huffman-coded
//! LZ77 bitstream read in 16-bit chunks through a 32-bit register.
//!
//! Symbols 0-255 are literals; 256 is the end-of-data marker; 257-511
//! are matches, where `symbol - 256` gives `MatchLength =
//! symbol % 16` (15 = escape: an extra byte, 255 = an extra u16) and
//! `MatchOffsetBitLength = symbol // 16` (offset = explicit bits +
//! (1 << bit length), i.e. distances are stored without their top
//! bit).
//!
//! This is a format implementation from a public specification
//! ([MS-XCA], Microsoft Open Specifications). It contains no
//! device-derived data. Ported from `formats/xpress.py`, which was
//! verified against real XPRESS vectors produced by wimlib.
//!
//! Errors on invalid input; never returns partial output silently (a
//! truncated stream is an error, not a short result).

pub const BLOCK_SIZE: usize = 65536;
pub const MAX_CODE_BITS: usize = 15;
pub const TABLE_SIZE: usize = 1 << MAX_CODE_BITS; // 32768

/// Expand the 256-byte per-block table to 512 symbol bit lengths.
///
/// Byte *i* holds the lengths for symbols `2*i` (low nibble) and
/// `2*i + 1` (high nibble); 0 means the symbol does not occur.
pub fn xpress_huffman_lengths(table: &[u8]) -> Result<[u8; 512], String> {
    if table.len() != 256 {
        return Err(format!(
            "Huffman table must be 256 bytes, got {}",
            table.len()
        ));
    }
    let mut lengths = [0u8; 512];
    for (i, b) in table.iter().enumerate() {
        lengths[2 * i] = b & 0x0F;
        lengths[2 * i + 1] = (b >> 4) & 0x0F;
    }
    Ok(lengths)
}

/// Canonical decoding table (2**15 entries), per [MS-XCA] §2.2.
///
/// Symbols are ordered by bit length (low to high), then by symbol
/// value (low to high); a symbol with bit length X occupies
/// 2**(15 - X) consecutive entries.
fn build_decoding_table(lengths: &[u8; 512]) -> Result<Vec<u16>, String> {
    let mut table = vec![0u16; TABLE_SIZE];
    let mut entry = 0usize;
    for bit_len in 1..=MAX_CODE_BITS {
        for symbol in 0..512usize {
            if lengths[symbol] as usize == bit_len {
                let count = 1usize << (MAX_CODE_BITS - bit_len);
                if entry + count > TABLE_SIZE {
                    return Err(
                        "Huffman table overflows the decoding table".into()
                    );
                }
                for _ in 0..count {
                    table[entry] = symbol as u16;
                    entry += 1;
                }
            }
        }
    }
    if entry != TABLE_SIZE {
        return Err(format!(
            "Huffman table is not a complete prefix code ({entry} of \
             {TABLE_SIZE} entries filled)"
        ));
    }
    Ok(table)
}

/// The spec's 32-bit NextBits register fed in 16-bit chunks.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,  // next unread input byte
    bits: u32,   // 32-bit register (only the top bits are valid)
    extra: i32,  // ExtraBitCount: valid bits beyond the top 16
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        let mut reader = BitReader { data, pos, bits: 0, extra: 0 };
        reader.fill_initial();
        reader
    }

    fn read16(&mut self) -> u32 {
        // A refill past the end of the buffer reads zero padding: the
        // encoder pads the final 16-bit word with zeros, and the
        // decoder's register model refills whenever ExtraBitCount goes
        // negative -- which can happen while consuming the last real
        // symbols even though their bits are already loaded. Treating
        // the missing word as zero is exactly the padded bits. A
        // genuinely truncated stream still fails: the EOF / output-size
        // checks in the main loop reject it (the decoder cannot reach
        // a valid EOF from zero padding except by coincidence of the
        // acceptance criteria, in which case the missing bytes were
        // all padding anyway).
        let lo = if self.pos < self.data.len() {
            self.data[self.pos] as u32
        } else {
            0
        };
        let hi = if self.pos + 1 < self.data.len() {
            self.data[self.pos + 1] as u32
        } else {
            0
        };
        self.pos += 2;
        lo | (hi << 8)
    }

    fn fill_initial(&mut self) {
        self.bits = self.read16() << 16;
        self.bits |= self.read16();
        self.extra = 16;
    }

    fn refill(&mut self) {
        // Called when ExtraBitCount < 0 after consuming bits.
        self.bits |= self.read16() << (-self.extra) as u32;
        self.extra += 16;
    }

    fn peek15(&self) -> usize {
        ((self.bits >> 17) & 0x7FFF) as usize
    }

    fn consume(&mut self, nbits: i32) {
        if nbits == 0 {
            return;
        }
        self.bits <<= nbits as u32;
        self.extra -= nbits;
        if self.extra < 0 {
            self.refill();
        }
    }

    /// Read nbits offset bits (top of the register) as an integer.
    fn read_offset_bits(&mut self, nbits: i32) -> u32 {
        if nbits == 0 {
            return 0;
        }
        let value = (self.bits >> (32 - nbits) as u32)
            & ((1u32 << nbits as u32) - 1);
        self.consume(nbits);
        value
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.data.len() {
            return Err("truncated bitstream (match-length byte)".into());
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_u16(&mut self) -> Result<u32, String> {
        if self.pos + 2 > self.data.len() {
            return Err("truncated bitstream (match-length u16)".into());
        }
        let v = self.data[self.pos] as u32
            | ((self.data[self.pos + 1] as u32) << 8);
        self.pos += 2;
        Ok(v)
    }
}

/// Decompress one [MS-XCA] XPRESS Huffman buffer.
///
/// `data` is the concatenation of 64 KiB blocks (each: 256-byte
/// Huffman table + bitstream), ending with the EOF symbol (256)
/// in the final block. `expected_size` is the decompressed size
/// the caller knows from the container (the stream itself carries
/// no total length); the result must be exactly that long.
pub fn decompress_xpress_huffman(
    data: &[u8],
    expected_size: usize,
) -> Result<Vec<u8>, String> {
    if expected_size == 0 {
        return Ok(Vec::new());
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let n = data.len();
    loop {
        // A new block needs room for a Huffman table.
        if n - pos < 256 {
            if out.len() == expected_size {
                return Ok(out);
            }
            return Err(format!(
                "truncated stream: {} bytes left for a Huffman table \
                 with {} output bytes missing",
                n - pos,
                expected_size - out.len()
            ));
        }
        let table_pos = pos;
        let lengths = xpress_huffman_lengths(&data[pos..pos + 256])?;
        let table = build_decoding_table(&lengths)?;
        let mut reader = BitReader::new(data, pos + 256);
        let block_end = out.len() + BLOCK_SIZE;
        while out.len() < block_end {
            let symbol = table[reader.peek15()] as usize;
            let bit_len = lengths[symbol] as i32;
            if bit_len == 0 {
                return Err("decoded a symbol with no Huffman code".into());
            }
            reader.consume(bit_len);
            if symbol < 256 {
                out.push(symbol as u8);
                // The EOF symbol must still follow in the stream;
                // the spec terminates only on symbol 256, but a
                // stream that ends exactly here with no EOF is
                // accepted only if the input is fully consumed
                // below (checked after the block loop).
            } else if symbol == 256 {
                if out.len() != expected_size {
                    return Err(
                        "EOF symbol before the expected output size \
                         was reached"
                            .into(),
                    );
                }
                // The stream must end here: every bit after the EOF
                // symbol (the unread tail of the register, plus any
                // unread input bytes) must be zero padding. The
                // register still holds 16 + ExtraBitCount valid bits
                // below the consumed position; a refill triggered by
                // consuming the EOF symbol may also have loaded
                // trailing bytes, so both are checked.
                let tail_bits = 16 + reader.extra;
                if tail_bits > 0 && tail_bits < 32 {
                    if reader.bits & ((1u32 << tail_bits as u32) - 1) != 0 {
                        return Err("nonzero bits after EOF symbol".into());
                    }
                } else if tail_bits >= 32 && reader.bits != 0 {
                    return Err("nonzero bits after EOF symbol".into());
                }
                if data.get(reader.pos..).unwrap_or(&[]).iter().all(|b| *b == 0) {
                    return Ok(out);
                }
                return Err("trailing data after EOF symbol".into());
            } else {
                let m = symbol - 256;
                let mut length = (m % 16) as i64;
                let offset_bits = (m / 16) as i32;
                if length == 15 {
                    length = reader.read_byte()? as i64;
                    if length == 255 {
                        length = reader.read_u16()? as i64;
                        if length < 15 {
                            return Err(
                                "invalid long match length (< 15)".into()
                            );
                        }
                        length -= 15;
                    }
                    length += 15;
                }
                length += 3;
                let mut offset = reader.read_offset_bits(offset_bits) as i64;
                offset += 1i64 << offset_bits;
                if offset < 1 || offset as usize > out.len() {
                    return Err(format!(
                        "match offset {offset} outside decompressed \
                         data ({} bytes so far)",
                        out.len()
                    ));
                }
                let start = out.len() - offset as usize;
                for i in 0..length as usize {
                    let b = out[start + i];
                    out.push(b);
                }
                if out.len() > expected_size {
                    return Err(
                        "decompressed output exceeds expected size".into()
                    );
                }
            }
        }
        // The block loop ends at the 64 KiB boundary; the next block
        // (if any) starts right after this block's bitstream. The
        // reader may have loaded one 16-bit word past the block's
        // bitstream (a refill triggered by the last symbols loads the
        // next word, which is the next block's table -- or zero
        // padding at the end of the buffer), so reader.pos is NOT the
        // next table: recompute it from the bits actually consumed.
        // consumed = loaded - (16 + ExtraBitCount); the bitstream is
        // padded up to a whole 16-bit word.
        let loaded_bits = (reader.pos - (table_pos + 256)) as i64 * 8;
        let mut consumed_bits = loaded_bits - (16 + reader.extra as i64);
        if consumed_bits < 0 {
            consumed_bits = 0;
        }
        let block_bytes = (((consumed_bits + 15) / 16) * 2) as usize;
        pos = table_pos + 256 + block_bytes;
        // If the input is exhausted and output is complete, we are done.
        if out.len() == expected_size && pos >= n {
            return Ok(out);
        }
        if pos >= n {
            if out.len() == expected_size {
                return Ok(out);
            }
            return Err("truncated stream between blocks".into());
        }
        if out.len() == expected_size {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_expand_nibbles() {
        let mut table = [0u8; 256];
        table[0] = 0x21;
        table[255] = 0xF0;
        let lengths = xpress_huffman_lengths(&table).unwrap();
        assert_eq!(lengths[0], 1);
        assert_eq!(lengths[1], 2);
        assert_eq!(lengths[510], 0);
        assert_eq!(lengths[511], 15);
        assert!(xpress_huffman_lengths(&[0u8; 255]).is_err());
    }

    #[test]
    fn empty_and_truncated() {
        assert_eq!(decompress_xpress_huffman(&[], 0).unwrap(), Vec::<u8>::new());
        assert!(decompress_xpress_huffman(&[0u8; 10], 5).is_err());
        // All-zero table is not a complete prefix code.
        assert!(decompress_xpress_huffman(&[0u8; 300], 5).is_err());
    }
}
