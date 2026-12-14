//! Synthetic-fixture tests ported from the Python test suite
//! (test_xpress.py, test_imgfs.py, test_bootblob.py,
//! test_coverage.py, test_fat.py, test_pelink_sdapp.py SD-app half,
//! test_cli*.py validation half).  All fixtures are hand-made;
//! nothing comes from any device image.  Real-image behaviour is
//! covered by the golden comparisons recorded in
//! remeasure/push-clean/perf/golden/manifest.json.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use wince_core::bootblob::{
    ascii_strings, find_boot_partition, parse_boot_blob,
    parse_boot_partition, utf16_strings, BOOT_STREAM_SIGNATURE,
};
use wince_core::coverage::{
    classify_rom_file, extract_pe_strings, scan_fat_pes, search_diag_nk,
};
use wince_core::fat::FatVolume;
use wince_core::imgfs::{
    find_imgfs_header, find_msflsh50, imgfs_status, parse_imgfs_header,
    parse_msflsh50, read_imgfs_file, walk_imgfs, IMGFS_COMPRESSION_LZX,
    IMGFS_COMPRESSION_XPH, IMGFS_DIR_BLOCK_MAGIC, IMGFS_UUID,
};
use wince_core::model::Json;
use wince_core::sdapp::{
    build_app_folder, build_blr, build_cfg, build_index_din, gate_inputs,
    make_sdimg, verify_blr,
};
use wince_core::sha256::sha256_hex;
use wince_core::xpress::{decompress_xpress_huffman, xpress_huffman_lengths};

// ---------------------------------------------------------------------------
// XPRESS (test_xpress.py): wimlib real vectors + test-only encoder
// ---------------------------------------------------------------------------

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const RUNS_BIN_CHUNK_HEX: &str = concat!(
    "9899999999898888888888888888888888888888888888888888888888888888",
    "7888888888888888888888888888888888888888888888888888888888888888",
    "8888888888888888888888888888888888888888888888888888888888888888",
    "8888888888888888888888888888888888888888888888888888888888888888",
    "0800000000000080000000000000008000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000080000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "03000be0e4e0ff8313e4ebffb40bf605ff3b1ffefb3f3fdfaffbf3fffe828183",
    "028403850486058706880789088a098b0a8c0b8d0c8e0d8f0e900f9110921193",
    "129413951496159716981799189a199b1a9c1b39003b3a3d3c3f3e4140434245",
    "44474649484b4a4d4c4f4e515053525554575659585b5a5d5c5f5e6160636265",
    "64676669686b6a6d6c6f6e717073727574777679787b7a7d7c7f7e8180838285",
    "84878689888b8a8d8c8f8e919093929594979699989b9a9d9c9f9ea1a0a3a2a5",
    "a4a7a6a9a8abaaadacafaeb1b0b3b2b5b4b7b6b9b8bbbabdbcbfbec1c0c3c2c5",
    "c4c7c6c9c8cbcacdcccfced1d0d3d2d5d4d7d6d9d8dbdadddcdfdee1e0e3e2e5",
    "e4e7e6e9e8ebeaedecefeef1f0f3f2f5f4faf6f700fffd260000",
);

const TEXT_CHUNK0_HEX: &str = concat!(
    "0000000000000000000000000000000003000000000000060000000000000000",
    "0000000000000000000005000000000060665666565555455555555555050000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0500000000000000000000000000000000000000000000000000000000000000",
    "0500000000000000000000000000005000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e7379a0f503b05ea8f56c14a63330aa28087bd96e27cc2e380fbb76d0020ffcf",
    "ff0000",
);

/// TEST-ONLY XPRESS Huffman encoder (match length capped at 17),
/// ported from test_xpress.py.  Not part of the tool.
fn encode_xpress_huffman(data: &[u8]) -> Vec<u8> {
    fn huffman_lengths(freqs: &[u64; 512]) -> [u8; 512] {
        // (count, order, tree) heap; tree = Leaf(sym) | Node(l, r)
        #[derive(Clone)]
        enum Tree {
            Leaf(usize),
            Node(Box<Tree>, Box<Tree>),
        }
        let mut items: Vec<(u64, usize, Tree)> = Vec::new();
        for (i, c) in freqs.iter().enumerate() {
            if *c > 0 {
                items.push((*c, i, Tree::Leaf(i)));
            }
        }
        if items.is_empty() {
            return [0; 512];
        }
        if items.len() == 1 {
            let mut lengths = [0u8; 512];
            if let Tree::Leaf(sym) = items[0].2 {
                lengths[sym] = 1;
            }
            lengths[256] = 1;
            return lengths;
        }
        let mut order = 512usize;
        while items.len() > 1 {
            items.sort_by_key(|(c, o, _)| (*c, *o));
            let (c1, _, t1) = items.remove(0);
            let (c2, _, t2) = items.remove(0);
            items.push((c1 + c2, order, Tree::Node(Box::new(t1), Box::new(t2))));
            order += 1;
        }
        let mut lengths = [0u8; 512];
        fn walk(tree: &Tree, depth: u8, lengths: &mut [u8; 512]) {
            match tree {
                Tree::Leaf(sym) => lengths[*sym] = depth,
                Tree::Node(l, r) => {
                    walk(l, depth + 1, lengths);
                    walk(r, depth + 1, lengths);
                }
            }
        }
        walk(&items[0].2, 0, &mut lengths);
        limit_lengths(lengths, 15)
    }

    fn limit_lengths(mut lengths: [u8; 512], max_bits: u8) -> [u8; 512] {
        let mut over = lengths.iter().filter(|l| **l > max_bits).count() as i64;
        if over > 0 {
            for l in lengths.iter_mut() {
                if *l > max_bits {
                    *l = max_bits;
                }
            }
            let mut bl_count = [0i64; 16];
            for l in lengths.iter() {
                if *l > 0 {
                    bl_count[*l as usize] += 1;
                }
            }
            while over > 0 {
                let mut m = (max_bits - 1) as usize;
                while m > 0 && bl_count[m] == 0 {
                    m -= 1;
                }
                assert!(m > 0, "cannot limit Huffman lengths");
                bl_count[m] -= 1;
                bl_count[m + 1] += 2;
                over -= 2;
            }
            let mut used: Vec<usize> =
                (0..512).filter(|i| lengths[*i] > 0).collect();
            used.sort_by_key(|i| (lengths[*i], *i));
            let mut new_lengths: Vec<u8> = Vec::new();
            for l in 1..=max_bits {
                for _ in 0..bl_count[l as usize] {
                    new_lengths.push(l);
                }
            }
            assert_eq!(new_lengths.len(), used.len());
            lengths = [0; 512];
            for (sym, l) in used.into_iter().zip(new_lengths) {
                lengths[sym] = l;
            }
        }
        let total: u64 = lengths
            .iter()
            .filter(|l| **l > 0)
            .map(|l| 1u64 << (max_bits - l))
            .sum();
        assert_eq!(total, 1u64 << max_bits, "incomplete code");
        lengths
    }

    fn canonical_codes(lengths: &[u8; 512]) -> HashMap<usize, (u32, u8)> {
        let mut codes = HashMap::new();
        let mut code = 0u32;
        for l in 1..=15u8 {
            for sym in 0..512 {
                if lengths[sym] == l {
                    codes.insert(sym, (code, l));
                    code += 1;
                }
            }
            code <<= 1;
        }
        codes
    }

    let mut out: Vec<u8> = Vec::new();
    for block in data.chunks(65536) {
        // Greedy LZ77 with a 3-byte hash dictionary.
        let mut symbols: Vec<(usize, Option<usize>)> = Vec::new();
        let mut index: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
        let n = block.len();
        let mut i = 0usize;
        while i < n {
            let (mut best_len, mut best_dist) = (0usize, 0usize);
            if i + 2 < n {
                let key = [block[i], block[i + 1], block[i + 2]];
                if let Some(positions) = index.get(&key) {
                    for pos in positions.iter().rev().take(8) {
                        let dist = i - pos;
                        if dist > 65535 {
                            continue;
                        }
                        let mut l = 0;
                        while i + l < n
                            && l < 17
                            && block[pos + l] == block[i + l]
                        {
                            l += 1;
                        }
                        if l >= 3 && l > best_len {
                            best_len = l;
                            best_dist = dist;
                        }
                    }
                }
                index.entry(key).or_default().push(i);
            }
            if best_len >= 3 {
                let hb = 31 - (best_dist as u32).leading_zeros() as usize;
                let sym = 256 + (best_len - 3) + 16 * hb;
                symbols.push((sym, Some(best_dist)));
                for j in i..i + best_len {
                    if j + 2 < n {
                        index
                            .entry([block[j], block[j + 1], block[j + 2]])
                            .or_default()
                            .push(j);
                    }
                }
                i += best_len;
            } else {
                symbols.push((block[i] as usize, None));
                i += 1;
            }
        }
        symbols.push((256, None));
        let mut freqs = [0u64; 512];
        for (sym, _) in &symbols {
            freqs[*sym] += 1;
        }
        let lengths = huffman_lengths(&freqs);
        let codes = canonical_codes(&lengths);
        let mut table = [0u8; 256];
        for i in 0..256 {
            table[i] = lengths[2 * i] | (lengths[2 * i + 1] << 4);
        }
        out.extend_from_slice(&table);
        let (mut acc, mut nbits) = (0u64, 0u32);
        let mut bitout: Vec<u8> = Vec::new();
        let emit = |code: u32, l: u8, acc: &mut u64, nbits: &mut u32, bitout: &mut Vec<u8>| {
            *acc = (*acc << l) | code as u64;
            *nbits += l as u32;
            while *nbits >= 16 {
                let word = ((*acc >> (*nbits - 16)) & 0xFFFF) as u16;
                bitout.extend_from_slice(&word.to_le_bytes());
                *acc &= (1u64 << (*nbits - 16)) - 1;
                *nbits -= 16;
            }
        };
        for (sym, dist) in &symbols {
            let (code, l) = codes[sym];
            emit(code, l, &mut acc, &mut nbits, &mut bitout);
            if let Some(dist) = dist {
                let hb = 31 - (*dist as u32).leading_zeros();
                emit(
                    (dist - (1usize << hb)) as u32,
                    hb as u8,
                    &mut acc,
                    &mut nbits,
                    &mut bitout,
                );
            }
        }
        if nbits > 0 {
            let word = ((acc << (16 - nbits)) & 0xFFFF) as u16;
            bitout.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&bitout);
    }
    out
}

#[test]
fn xpress_wimlib_vectors() {
    let mut orig = vec![b'A'; 5000];
    orig.extend(vec![0u8; 3000]);
    for _ in 0..4000 {
        orig.extend_from_slice(b"BC");
    }
    for _ in 0..40 {
        orig.extend(0u8..=255);
    }
    let chunk = hex_bytes(RUNS_BIN_CHUNK_HEX);
    assert_eq!(
        decompress_xpress_huffman(&chunk, orig.len()).unwrap(),
        orig
    );
    let text_orig: Vec<u8> = b"The quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(65536)
        .collect();
    let chunk = hex_bytes(TEXT_CHUNK0_HEX);
    assert_eq!(
        decompress_xpress_huffman(&chunk, 65536).unwrap(),
        text_orig
    );
    let lengths = xpress_huffman_lengths(&hex_bytes(RUNS_BIN_CHUNK_HEX)[..256])
        .unwrap();
    assert!(lengths.iter().all(|l| *l <= 15));
    assert!(lengths[65] > 0); // 'A' occurs
}

#[test]
fn xpress_roundtrips() {
    let roundtrip = |data: &[u8]| {
        let enc = encode_xpress_huffman(data);
        assert_eq!(
            decompress_xpress_huffman(&enc, data.len()).unwrap(),
            data
        );
    };
    assert_eq!(decompress_xpress_huffman(&[], 0).unwrap(), Vec::<u8>::new());
    roundtrip(b"Z");
    roundtrip(b"hello world, hello XPRESS world!");
    roundtrip(&b"abcdefgh".repeat(1000));
    let mut runs = vec![b'A'; 5000];
    runs.extend(vec![0u8; 3000]);
    for _ in 0..4000 {
        runs.extend_from_slice(b"BC");
    }
    roundtrip(&runs);
    // Pseudo-random fixed seed (LCG; Python used random.Random(1234),
    // the property is the round-trip, not the exact bytes).
    let mut state = 1234u64;
    let data: Vec<u8> = (0..20000)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect();
    roundtrip(&data);
    let multi: Vec<u8> = b"Lorem ipsum dolor sit amet. "
        .iter()
        .copied()
        .cycle()
        .take(70000)
        .collect();
    roundtrip(&multi);
    roundtrip(&vec![b'Q'; 70000]);
}

#[test]
fn xpress_errors() {
    assert!(decompress_xpress_huffman(&[], 10).is_err());
    assert!(decompress_xpress_huffman(&[0u8; 100], 10).is_err());
    assert!(decompress_xpress_huffman(&[0u8; 272], 10).is_err());
    let mut enc = encode_xpress_huffman(b"abc");
    enc.extend_from_slice(&[0xFF, 0xFF]);
    assert!(decompress_xpress_huffman(&enc, 3).is_err());
    let enc = encode_xpress_huffman(b"abcabcabc");
    assert!(decompress_xpress_huffman(&enc, 4).is_err());
}

// ---------------------------------------------------------------------------
// IMGFS (test_imgfs.py)
// ---------------------------------------------------------------------------

const BPB: usize = 0x800;
const DIRENT: usize = 0x34;
const ENTRIES_PER_BLOCK: usize = (BPB - 8) / DIRENT;
const MAGIC_FILE: u32 = 0xFFFF_F6FE;
const MAGIC_MODULE: u32 = 0xFFFF_FEFE;
const MAGIC_SECTION: u32 = 0xFFFF_F6FD;
const MAGIC_NAME: u32 = 0xFFFF_FEFB;

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}
fn name_hash(name: &str) -> u32 {
    if name.len() <= 4 {
        return 0;
    }
    let mut base = name;
    if let Some(i) = name.rfind('.') {
        if i == name.len() - 4 && i >= 4 {
            base = &name[..i];
        }
    }
    let b = base.as_bytes();
    ((b[0] as u32) << 24)
        | ((b[1] as u32) << 16)
        | ((b[b.len() - 2] as u32) << 8)
        | b[b.len() - 1] as u32
}

struct ImgfsBuilder {
    buf: Vec<u8>,
    chunk_next: usize,
    dir_slots: Vec<usize>,
    slot: usize,
}

impl ImgfsBuilder {
    fn new(compression: u32, n_dir_blocks: usize) -> Self {
        let mut buf = vec![0u8; 0x800 * (1 + n_dir_blocks) + 0x4000];
        let mut dir_slots = Vec::new();
        for b in 0..n_dir_blocks {
            let base = 0x800 * (1 + b);
            put_u32(&mut buf, base, IMGFS_DIR_BLOCK_MAGIC);
            put_u32(
                &mut buf,
                base + 4,
                if b + 1 < n_dir_blocks {
                    (0x800 * (2 + b)) as u32
                } else {
                    0
                },
            );
            for i in 0..ENTRIES_PER_BLOCK {
                dir_slots.push(base + 8 + i * DIRENT);
            }
        }
        buf[0..16].copy_from_slice(&IMGFS_UUID);
        put_u32(&mut buf, 0x10, 1);
        put_u32(&mut buf, 0x14, 1);
        put_u32(&mut buf, 0x18, 1);
        put_u32(&mut buf, 0x1C, DIRENT as u32);
        put_u32(&mut buf, 0x20, 0x20);
        put_u32(&mut buf, 0x24, BPB as u32);
        put_u32(&mut buf, 0x28, 0x1000);
        put_u32(&mut buf, 0x2C, compression);
        put_u32(&mut buf, 0x30, 0);
        put_u32(&mut buf, 0x34, 0x40);
        ImgfsBuilder {
            buf,
            chunk_next: 0x800 * (1 + n_dir_blocks),
            dir_slots,
            slot: 0,
        }
    }

    fn alloc_entry(&mut self) -> usize {
        let off = self.dir_slots[self.slot];
        self.slot += 1;
        off
    }

    fn alloc_chunk(&mut self, data: &[u8]) -> usize {
        let off = self.chunk_next;
        self.buf[off..off + data.len()].copy_from_slice(data);
        self.chunk_next += ((data.len() + 63) / 64) * 64;
        off
    }

    fn nameinfo(&mut self, entry_off: usize, name: &str) {
        if name.len() <= 4 {
            put_u16(&mut self.buf, entry_off + 12, name.len() as u16);
            put_u16(&mut self.buf, entry_off + 14, 0);
            let raw = utf16(name);
            self.buf[entry_off + 16..entry_off + 16 + raw.len()]
                .copy_from_slice(&raw);
            return;
        }
        if name.len() <= 24 {
            let name_off = self.alloc_entry();
            put_u32(&mut self.buf, name_off, MAGIC_NAME);
            let raw = utf16(name);
            self.buf[name_off + 4..name_off + 4 + raw.len()]
                .copy_from_slice(&raw);
            put_u16(&mut self.buf, entry_off + 12, name.len() as u16);
            put_u16(&mut self.buf, entry_off + 14, 2);
            put_u32(&mut self.buf, entry_off + 16, name_hash(name));
            put_u32(&mut self.buf, entry_off + 20, name_off as u32);
        } else {
            let raw = utf16(name);
            let chunk_off = self.alloc_chunk(&raw);
            put_u16(&mut self.buf, entry_off + 12, name.len() as u16);
            put_u16(&mut self.buf, entry_off + 14, 0);
            put_u32(&mut self.buf, entry_off + 16, name_hash(name));
            put_u32(&mut self.buf, entry_off + 20, chunk_off as u32);
        }
    }

    fn index_block(&mut self, areas: &[(&[u8], &[u8])]) -> (usize, usize) {
        let mut recs: Vec<u8> = Vec::new();
        for (comp, full) in areas {
            let ptr = self.alloc_chunk(comp);
            recs.extend_from_slice(&(comp.len() as u16).to_le_bytes());
            recs.extend_from_slice(&(full.len() as u16).to_le_bytes());
            recs.extend_from_slice(&(ptr as u32).to_le_bytes());
        }
        let size = ((recs.len() + 63) / 64) * 64;
        recs.resize(size, 0);
        let ptr = self.alloc_chunk(&recs);
        (ptr, size)
    }

    fn add_file(&mut self, name: &str, data: &[u8], compress: bool) -> usize {
        let off = self.alloc_entry();
        let comp;
        let comp_ref: &[u8] = if compress {
            comp = encode_xpress_huffman(data);
            &comp
        } else {
            data
        };
        let (iptr, isize) = self.index_block(&[(comp_ref, data)]);
        put_u32(&mut self.buf, off, MAGIC_FILE);
        put_u32(&mut self.buf, off + 4, 0);
        put_u32(&mut self.buf, off + 8, 0);
        self.nameinfo(off, name);
        put_u32(&mut self.buf, off + 24, data.len() as u32);
        put_u32(&mut self.buf, off + 28, 0x20);
        put_u32(&mut self.buf, off + 44, iptr as u32);
        put_u32(&mut self.buf, off + 48, isize as u32);
        off
    }

    fn add_module(
        &mut self,
        name: &str,
        pe_data: &[u8],
        sections: &[(&str, &[u8], bool)],
    ) -> usize {
        let off = self.alloc_entry();
        let comp = encode_xpress_huffman(pe_data);
        let (iptr, isize) = self.index_block(&[(&comp, pe_data)]);
        let mut sec_offs = Vec::new();
        let mut prev = 0usize;
        for (sec_name, sec_data, compress) in sections {
            let sec_off = self.alloc_entry();
            sec_offs.push(sec_off);
            let scomp;
            let scomp_ref: &[u8] = if *compress {
                scomp = encode_xpress_huffman(sec_data);
                &scomp
            } else {
                sec_data
            };
            let (siptr, sisize) = self.index_block(&[(scomp_ref, sec_data)]);
            put_u32(&mut self.buf, sec_off, MAGIC_SECTION);
            put_u32(&mut self.buf, sec_off + 4, 0);
            put_u32(&mut self.buf, sec_off + 8, 0);
            self.nameinfo(sec_off, sec_name);
            put_u32(&mut self.buf, sec_off + 24, sec_data.len() as u32);
            put_u32(&mut self.buf, sec_off + 28, siptr as u32);
            put_u32(&mut self.buf, sec_off + 32, sisize as u32);
            if prev != 0 {
                put_u32(&mut self.buf, prev + 8, sec_off as u32);
            }
            prev = sec_off;
        }
        put_u32(&mut self.buf, off, MAGIC_MODULE);
        put_u32(&mut self.buf, off + 4, 0);
        put_u32(
            &mut self.buf,
            off + 8,
            sec_offs.first().copied().unwrap_or(0) as u32,
        );
        self.nameinfo(off, name);
        put_u32(&mut self.buf, off + 24, pe_data.len() as u32);
        put_u32(&mut self.buf, off + 28, 0x20);
        put_u32(&mut self.buf, off + 44, iptr as u32);
        put_u32(&mut self.buf, off + 48, isize as u32);
        off
    }

    fn bytes(&self) -> Vec<u8> {
        self.buf[..self.chunk_next].to_vec()
    }
}

fn msflsh50_sector() -> Vec<u8> {
    let mut data = vec![0u8; 512];
    data[0..8].copy_from_slice(b"MSFLSH50");
    put_u32(&mut data, 8, 32);
    put_u32(&mut data, 12, 84);
    data[16..24].copy_from_slice(b"LOGO\0\0\0\0");
    put_u32(&mut data, 24, 0);
    put_u32(&mut data, 28, 9);
    data[32..40].copy_from_slice(b"MODEM\0\0\0");
    put_u32(&mut data, 40, 9);
    put_u32(&mut data, 44, 0x10);
    let base = 16 + 32;
    for (i, (t, lsize, compact)) in
        [(0u32, 0x54u32, 0u32), (1, 0x684, 2), (2, 0xFFFF_FFFF, 2)]
            .iter()
            .enumerate()
    {
        let off = base + 28 * i;
        put_u32(&mut data, off, *t);
        put_u32(&mut data, off + 12, *lsize);
        put_u32(&mut data, off + 16, 0x40);
        put_u32(&mut data, off + 20, 0x20000);
        put_u32(&mut data, off + 24, *compact);
    }
    data
}

#[test]
fn imgfs_msflsh50() {
    let parsed = parse_msflsh50(&msflsh50_sector()).unwrap();
    let extra = parsed.get("extra").unwrap().as_arr().unwrap();
    assert_eq!(extra[0].get("name").unwrap().as_str(), Some("LOGO"));
    assert_eq!(extra[1].get("name").unwrap().as_str(), Some("MODEM"));
    assert_eq!(extra[0].get("size").unwrap().as_i64(), Some(9));
    let regions = parsed.get("regions").unwrap().as_arr().unwrap();
    let types: Vec<&str> = regions
        .iter()
        .map(|r| r.get("type_name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(types, ["xip", "readonly", "filesys"]);
    assert_eq!(regions[2].get("lsize").unwrap().as_i64(), Some(0xFFFF_FFFF));
    assert!(parse_msflsh50(b"MSFLSH51").is_err());
    let mut bad = msflsh50_sector();
    put_u32(&mut bad, 8, 17);
    assert!(parse_msflsh50(&bad).is_err());
    let mut bad = msflsh50_sector();
    put_u32(&mut bad, 12, 29);
    assert!(parse_msflsh50(&bad).is_err());
    assert!(parse_msflsh50(&msflsh50_sector()[..100]).is_err());

    let mut buf = vec![0u8; 0x10000];
    buf[0x800..0x808].copy_from_slice(b"MSFLSH50");
    assert_eq!(find_msflsh50(&buf), Some(0x800));
    assert_eq!(find_msflsh50(&vec![0u8; 0x10000]), None);
    let mut buf = vec![0u8; 0x2000];
    buf[0x1000..0x1010].copy_from_slice(&IMGFS_UUID);
    assert_eq!(find_imgfs_header(&buf), Some(0x1000));
    assert_eq!(find_imgfs_header(&vec![0u8; 0x2000]), None);
}

fn build_imgfs_fixture() -> Vec<u8> {
    let mut b = ImgfsBuilder::new(0x0052_5058, 1);
    b.add_file("readme.txt", b"hello imgfs world", false);
    b.add_file("ab", b"short name, inline", false);
    b.add_file(
        "a_very_long_filename_for_imgfs.txt",
        b"long name lives in a raw chunk",
        false,
    );
    let pe = b"MZ fake pe header".repeat(100);
    b.add_module(
        "test.dll",
        &pe,
        &[(".text", &vec![0x90u8; 2000], true), (".data", &[0u8; 64], false)],
    );
    b.bytes()
}

#[test]
fn imgfs_header_and_walk() {
    let region = build_imgfs_fixture();
    let hdr = parse_imgfs_header(&region).unwrap();
    assert_eq!(hdr.direntsize, 0x34);
    assert_eq!(hdr.bytesperchunk, 64);
    assert_eq!(hdr.entriesperblock, 39);
    assert_eq!(hdr.compression, "XPR");
    assert!(parse_imgfs_header(&vec![0u8; 0x800]).is_err());
    let mut bad = region.clone();
    put_u32(&mut bad, 0x1C, 0x30);
    assert!(parse_imgfs_header(&bad).is_err());

    let result = walk_imgfs(&region, false).unwrap();
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    let names: Vec<&str> =
        result.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        ["readme.txt", "ab", "a_very_long_filename_for_imgfs.txt", "test.dll"]
    );
    let module = &result.files[3];
    assert!(module.is_module);
    assert_eq!(module.sections.len(), 2);
    assert_eq!(module.sections[0].size, 2000);
    assert_eq!(module.areas[0].fullsize, 1700);

    let result = walk_imgfs(&region, true).unwrap();
    assert_eq!(
        result.files[0].data.as_ref().unwrap().as_ref().unwrap(),
        b"hello imgfs world"
    );
    let module = &result.files[3];
    assert_eq!(
        module.data.as_ref().unwrap().as_ref().unwrap(),
        &b"MZ fake pe header".repeat(100)
    );
    assert_eq!(
        module.sections[0].data.as_ref().unwrap().as_ref().unwrap(),
        &vec![0x90u8; 2000]
    );
    assert_eq!(
        read_imgfs_file(&region, "README.TXT").unwrap(),
        b"hello imgfs world"
    );
    assert!(read_imgfs_file(&region, "nope.txt").is_err());
}

#[test]
fn imgfs_chain_and_skips() {
    let mut b = ImgfsBuilder::new(0x0052_5058, 2);
    b.add_file("first.txt", b"in block one", false);
    for i in 0..37 {
        b.add_file(&format!("f{i:02}.txt"), b"x", false);
    }
    b.add_file("second.txt", b"in block two", false);
    let result = walk_imgfs(&b.bytes(), false).unwrap();
    assert_eq!(result.files.len(), 39);
    assert!(result.files.iter().any(|f| f.name == "second.txt"));

    let mut region = build_imgfs_fixture();
    put_u32(&mut region, 0x800, 0xDEAD_BEEF);
    let result = walk_imgfs(&region, false).unwrap();
    assert!(result.files.is_empty());
    assert!(result.warnings.iter().any(|w| w.contains("bad magic")));

    let mut b = ImgfsBuilder::new(0x0052_5058, 1);
    b.add_file("kept.txt", b"data", false);
    let free_off = b.alloc_entry();
    for i in 0..DIRENT {
        b.buf[free_off + i] = 0xFF;
    }
    let unk_off = b.alloc_entry();
    put_u32(&mut b.buf, unk_off, 0x1234_5678);
    let result = walk_imgfs(&b.bytes(), false).unwrap();
    assert_eq!(result.files.len(), 1);
    assert!(result.warnings.iter().any(|w| w.contains("unknown magic")));
}

#[test]
fn imgfs_xph_lzx_listed_not_decoded() {
    for (compression, label) in
        [(IMGFS_COMPRESSION_XPH, "XPH"), (IMGFS_COMPRESSION_LZX, "LZX")]
    {
        let mut b = ImgfsBuilder::new(compression, 1);
        b.add_file("comp.bin", &vec![b'A'; 5000], true);
        let result = walk_imgfs(&b.bytes(), true).unwrap();
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].data, Some(None));
        assert!(result.files[0]
            .data_error
            .as_ref()
            .unwrap()
            .contains(label));
    }
    let status = imgfs_status();
    assert_eq!(status.get("status").unwrap().as_str(), Some("partial"));
}

// ---------------------------------------------------------------------------
// bootblob (test_bootblob.py)
// ---------------------------------------------------------------------------

fn mbr_with_boot(lba: u32, sectors: u32) -> Vec<u8> {
    let mut mbr = vec![0u8; 512];
    let e = 0x1BE + 16;
    mbr[e + 4] = 0x53;
    put_u32(&mut mbr, e + 8, lba);
    put_u32(&mut mbr, e + 12, sectors);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn blob_fixture() -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    put_u32(&mut buf, 0, BOOT_STREAM_SIGNATURE);
    put_u32(&mut buf, 4, 1);
    buf[2068..2072].copy_from_slice(b"STMP");
    let rec = b"ACME   MODEL9  V123            PLATFORM9";
    buf[3000..3000 + rec.len()].copy_from_slice(rec);
    buf
}

#[test]
fn bootblob_parse() {
    let blob = parse_boot_blob(&blob_fixture(), 1, 0x53, 131072).unwrap();
    assert!(blob.signature_ok);
    assert_eq!(blob.stmp_offsets, vec![2068]);
    assert_eq!(blob.offset, 131072);
    assert!(!blob.has_pe_header);
    assert!(blob
        .model_strings
        .iter()
        .any(|s| s == "ACME   MODEL9  V123            PLATFORM9"));

    // High-entropy payload (deterministic pseudo-random).
    let mut state = 0x1234_5678u64;
    let data: Vec<u8> = (0..65536)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect();
    let blob = parse_boot_blob(&data, -1, 0x53, 0).unwrap();
    assert!(!blob.signature_ok);
    assert!(blob.payload_assessment.contains("high-entropy"));
    assert!(blob.entropy_blocks[0].2 > 7.5);

    let blob = parse_boot_blob(&vec![0u8; 65536], -1, 0x53, 0).unwrap();
    assert!(blob.code_like_blocks.is_empty());
    assert_eq!(blob.zero_ranges, vec![(0, 65536)]);
    assert!(parse_boot_blob(b"tiny", -1, 0x53, 0).is_err());

    let part = find_boot_partition(&mbr_with_boot(256, 1024)).unwrap();
    assert_eq!(part.1, 0x53);
    assert_eq!(part.2, 256 * 512);
    assert_eq!(part.3, 1024 * 512);
    assert!(find_boot_partition(&vec![0u8; 512]).is_none());

    let dir = temp_dir("bootblob");
    let path = dir.join("img.bin");
    let mut image = mbr_with_boot(1, 16);
    image.extend_from_slice(&blob_fixture());
    std::fs::write(&path, &image).unwrap();
    let parsed = parse_boot_partition(&path.to_string_lossy()).unwrap();
    assert!(parsed.signature_ok);
    assert_eq!(parsed.stmp_offsets, vec![2068]);
    std::fs::write(&path, vec![0u8; 512]).unwrap();
    assert!(parse_boot_partition(&path.to_string_lossy()).is_err());

    let data = b"\x00hello world\x00\x00W\x00o\x00r\x00l\x00d\x00!\x00";
    assert!(ascii_strings(data, 4)
        .iter()
        .any(|(_, t)| t == "hello world"));
    assert!(utf16_strings(data, 4).iter().any(|t| t == "World!"));
}

// ---------------------------------------------------------------------------
// synthetic FAT (synth_fat.py + test_fat.py + test_coverage.py scan)
// ---------------------------------------------------------------------------

fn short_name(name: &str) -> [u8; 11] {
    let (base, ext) = match name.rfind('.') {
        Some(i) => (&name[..i], &name[i + 1..]),
        None => (name, ""),
    };
    let clean = |s: &str, n: usize| -> String {
        s.to_uppercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "$%'-_@~`!(){}^#&".contains(*c))
            .take(n)
            .collect()
    };
    let mut out = [b' '; 11];
    out[..clean(base, 8).len()].copy_from_slice(clean(base, 8).as_bytes());
    out[8..8 + clean(ext, 3).len()].copy_from_slice(clean(ext, 3).as_bytes());
    out
}

fn lfn_checksum(short11: &[u8; 11]) -> u8 {
    let mut total = 0u32;
    for b in short11 {
        total = (((total & 1) << 7) | (total >> 1)) + *b as u32;
        total &= 0xFF;
    }
    total as u8
}

fn lfn_entries(lfn: &str, short11: &[u8; 11], bad: bool) -> Vec<Vec<u8>> {
    let mut raw = utf16(lfn);
    raw.extend_from_slice(&[0, 0]);
    let chunks: Vec<&[u8]> = raw.chunks(26).collect();
    let cksum = if bad {
        lfn_checksum(short11) ^ 0xFF
    } else {
        lfn_checksum(short11)
    };
    let n = chunks.len();
    let mut out = Vec::new();
    for (idx, chunk) in chunks.iter().rev().enumerate() {
        let seq = (n - idx) as u8;
        let mut entry = vec![0u8; 32];
        entry[0] = seq | if idx == 0 { 0x40 } else { 0 };
        entry[11] = 0x0F;
        entry[13] = cksum;
        let mut padded = chunk.to_vec();
        padded.resize(26, 0xFF);
        entry[1..11].copy_from_slice(&padded[0..10]);
        entry[14..26].copy_from_slice(&padded[10..22]);
        entry[28..32].copy_from_slice(&padded[22..26]);
        out.push(entry);
    }
    out
}

#[derive(Default)]
struct FatNode {
    name: String,
    is_dir: bool,
    content: Vec<u8>,
    deleted: bool,
    bad_lfn: bool,
    children: Vec<FatNode>,
    cluster: u32,
}

/// Build a synthetic FAT12/16/32 image; returns its bytes.
/// Spec: (path, content, is_dir, deleted, bad_lfn).
fn build_fat_image(
    fat_type: u32,
    spec: &[(&str, &[u8], bool, bool, bool)],
) -> Vec<u8> {
    let (bps, spc) = (512usize, 1usize);
    let reserved = if fat_type == 32 { 32 } else { 1 };
    let root_entries = if fat_type == 32 { 0 } else { 512 };
    let n_files = spec.iter().filter(|s| !s.2).count();
    let n_dirs = spec.iter().filter(|s| s.2).count();
    let data_clusters = (n_files + n_dirs + 2).max(16);
    let (total_clusters, fat_sectors) = match fat_type {
        12 => (data_clusters.max(100), 1),
        16 => (data_clusters.max(5000), 20),
        _ => (66000, 512),
    };
    let root_sectors = (root_entries * 32 + bps - 1) / bps;
    let total_sectors = reserved + fat_sectors + root_sectors + total_clusters;
    let first_data = reserved + fat_sectors + root_sectors;

    let mut root = FatNode {
        name: String::new(),
        is_dir: true,
        ..Default::default()
    };
    for (path, content, is_dir, deleted, bad_lfn) in spec {
        let parts: Vec<&str> =
            path.split('\\').filter(|p| !p.is_empty()).collect();
        fn descend<'a>(node: &'a mut FatNode, parts: &[&str]) -> &'a mut FatNode {
            if parts.is_empty() {
                return node;
            }
            let idx = match node
                .children
                .iter()
                .position(|c| c.name == parts[0] && c.is_dir)
            {
                Some(i) => i,
                None => {
                    node.children.push(FatNode {
                        name: parts[0].to_string(),
                        is_dir: true,
                        ..Default::default()
                    });
                    node.children.len() - 1
                }
            };
            descend(&mut node.children[idx], &parts[1..])
        }
        let parent = descend(&mut root, &parts[..parts.len() - 1]);
        parent.children.push(FatNode {
            name: parts[parts.len() - 1].to_string(),
            is_dir: *is_dir,
            content: content.to_vec(),
            deleted: *deleted,
            bad_lfn: *bad_lfn,
            ..Default::default()
        });
    }

    fn alloc(node: &mut FatNode, next: &mut u32) {
        node.cluster = *next;
        *next += 1;
        for c in &mut node.children {
            alloc(c, next);
        }
    }
    let mut next_cluster = if fat_type == 32 { 3 } else { 2 };
    for c in &mut root.children {
        alloc(c, &mut next_cluster);
    }
    if fat_type == 32 {
        root.cluster = 2;
    }

    fn dir_bytes(node: &FatNode, fat_type: u32) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for child in &node.children {
            let short11 = short_name(&child.name);
            let base = String::from_utf8_lossy(&short11[..8])
                .trim_end()
                .to_string();
            let ext = String::from_utf8_lossy(&short11[8..])
                .trim_end()
                .to_string();
            let short_form =
                if ext.is_empty() { base } else { format!("{base}.{ext}") };
            if child.name != short_form {
                for e in lfn_entries(&child.name, &short11, child.bad_lfn) {
                    out.extend_from_slice(&e);
                }
            }
            let mut ent = vec![0u8; 32];
            ent[0..11].copy_from_slice(&short11);
            ent[11] = if child.is_dir { 0x10 } else { 0x20 };
            let date = (40u16 << 9) | (6 << 5) | 15;
            let time = (10u16 << 11) | (30 << 5);
            put_u16(&mut ent, 14, date);
            put_u16(&mut ent, 16, time);
            put_u16(&mut ent, 18, date);
            put_u16(&mut ent, 22, date);
            put_u16(&mut ent, 24, time);
            let cluster =
                if child.is_dir || !child.content.is_empty() {
                    child.cluster
                } else {
                    0
                };
            if fat_type == 32 {
                put_u16(&mut ent, 20, (cluster >> 16) as u16);
            }
            put_u16(&mut ent, 26, (cluster & 0xFFFF) as u16);
            put_u32(
                &mut ent,
                28,
                if child.is_dir {
                    0
                } else {
                    child.content.len() as u32
                },
            );
            if child.deleted {
                ent[0] = 0xE5;
            }
            out.extend_from_slice(&ent);
        }
        out.extend_from_slice(&[0u8; 32]);
        out
    }

    let mut fat = vec![0u8; fat_sectors * bps];
    let eoc: u32 = match fat_type {
        12 => 0xFFF,
        16 => 0xFFFF,
        _ => 0x0FFF_FFFF,
    };
    let set_fat = |fat: &mut Vec<u8>, cluster: u32, value: u32| {
        match fat_type {
            12 => {
                let off = (cluster + cluster / 2) as usize;
                if cluster & 1 != 0 {
                    fat[off] = (fat[off] & 0x0F) | ((value << 4) & 0xF0) as u8;
                    fat[off + 1] = (value >> 4) as u8;
                } else {
                    fat[off] = (value & 0xFF) as u8;
                    fat[off + 1] =
                        (fat[off + 1] & 0xF0) | ((value >> 8) & 0x0F) as u8;
                }
            }
            16 => put_u16(fat, (cluster * 2) as usize, value as u16),
            _ => put_u32(fat, (cluster * 4) as usize, value),
        }
    };
    set_fat(&mut fat, 0, eoc);
    set_fat(&mut fat, 1, eoc);
    if fat_type == 32 {
        set_fat(&mut fat, 2, eoc);
    }
    fn collect<'a>(node: &'a FatNode, out: &mut Vec<&'a FatNode>) {
        for c in &node.children {
            out.push(c);
            collect(c, out);
        }
    }
    let mut all_nodes: Vec<&FatNode> = Vec::new();
    collect(&root, &mut all_nodes);
    for node in &all_nodes {
        if node.is_dir || !node.content.is_empty() {
            set_fat(&mut fat, node.cluster, eoc);
        }
    }

    let mut bs = vec![0u8; bps];
    bs[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    bs[3..11].copy_from_slice(b"MSWIN4.1");
    put_u16(&mut bs, 11, bps as u16);
    bs[13] = spc as u8;
    put_u16(&mut bs, 14, reserved as u16);
    bs[16] = 1;
    put_u16(&mut bs, 17, root_entries as u16);
    put_u16(
        &mut bs,
        19,
        if total_sectors < 65536 {
            total_sectors as u16
        } else {
            0
        },
    );
    bs[21] = 0xF8;
    put_u16(
        &mut bs,
        22,
        if fat_type != 32 { fat_sectors as u16 } else { 0 },
    );
    put_u32(
        &mut bs,
        32,
        if total_sectors >= 65536 {
            total_sectors as u32
        } else {
            0
        },
    );
    if fat_type == 32 {
        put_u32(&mut bs, 36, fat_sectors as u32);
        put_u32(&mut bs, 44, 2);
        bs[71..82].copy_from_slice(b"SYNTHVOL   ");
        bs[82..90].copy_from_slice(b"FAT32   ");
    } else {
        bs[43..54].copy_from_slice(b"SYNTHVOL   ");
        bs[54..62].copy_from_slice(if fat_type == 16 {
            b"FAT16   "
        } else {
            b"FAT12   "
        });
    }
    bs[510] = 0x55;
    bs[511] = 0xAA;

    let mut img = vec![0u8; total_sectors * bps];
    img[..bps].copy_from_slice(&bs);
    img[reserved * bps..reserved * bps + fat.len()].copy_from_slice(&fat);
    if fat_type != 32 {
        let off = (reserved + fat_sectors) * bps;
        let dir = dir_bytes(&root, fat_type);
        img[off..off + dir.len()].copy_from_slice(&dir);
    } else {
        let off = first_data * bps;
        let dir = dir_bytes(&root, fat_type);
        img[off..off + dir.len()].copy_from_slice(&dir);
    }
    for node in &all_nodes {
        let off = (first_data + (node.cluster as usize - 2)) * bps;
        if node.is_dir {
            let dir = dir_bytes(node, fat_type);
            img[off..off + dir.len()].copy_from_slice(&dir);
        } else if !node.content.is_empty() {
            img[off..off + node.content.len()].copy_from_slice(&node.content);
        }
    }
    img
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wince-test-{tag}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fat_walk_all_types() {
    let spec: Vec<(&str, &[u8], bool, bool, bool)> = vec![
        ("README.TXT", b"hello synthetic world", false, false, false),
        ("Long File Name.txt", b"lfn content here", false, false, false),
        ("SUBDIR\\Inner File.dat", b"\x00\x01\x02\x03inner", false, false, false),
        ("SUBDIR\\PLAIN.BIN", b"plain", false, false, false),
        ("EMPTY.DAT", b"", false, false, false),
        ("Deleted File.txt", b"must not appear", false, true, false),
        ("Bad Checksum Long Name.txt", b"fallback", false, false, true),
        ("EMPTYDIR", b"", true, false, false),
    ];
    for fat_type in [12u32, 16, 32] {
        let dir = temp_dir(&format!("fat{fat_type}"));
        let path = dir.join("vol.img");
        std::fs::write(&path, build_fat_image(fat_type, &spec)).unwrap();
        let mut vol =
            FatVolume::open(&path.to_string_lossy(), 0, -1).unwrap();
        assert_eq!(vol.boot.fat_type, fat_type);
        let entries = vol.walk().unwrap();
        let paths: Vec<&str> =
            entries.iter().map(|e| e.path.as_str()).collect();
        for want in [
            "\\README.TXT",
            "\\Long File Name.txt",
            "\\SUBDIR",
            "\\SUBDIR\\Inner File.dat",
            "\\SUBDIR\\PLAIN.BIN",
            "\\EMPTY.DAT",
            "\\EMPTYDIR",
        ] {
            assert!(paths.contains(&want), "fat{fat_type}: {want} in {paths:?}");
        }
        assert!(!paths.contains(&"\\Deleted File.txt"));
        assert!(paths.iter().any(|p| p.starts_with("\\BADCHEC")));
        assert!(!paths.contains(&"\\Bad Checksum Long Name.txt"));
        let by_path: HashMap<&str, &wince_core::fat::FatEntry> =
            entries.iter().map(|e| (e.path.as_str(), e)).collect();
        assert_eq!(
            vol.read_file(by_path["\\README.TXT"]).unwrap(),
            b"hello synthetic world"
        );
        assert_eq!(
            vol.read_file(by_path["\\SUBDIR\\Inner File.dat"]).unwrap(),
            b"\x00\x01\x02\x03inner"
        );
        assert_eq!(vol.read_file(by_path["\\EMPTY.DAT"]).unwrap(), b"");
        let readme = by_path["\\README.TXT"];
        assert_eq!(
            sha256_hex(&vol.read_file(readme).unwrap()),
            sha256_hex(b"hello synthetic world")
        );
        let lfn = by_path["\\Long File Name.txt"];
        assert_eq!(lfn.size as usize, b"lfn content here".len());
        assert_eq!(lfn.modified, Some((2020, 6, 15, 10, 30, 0)));
        let chain = vol.cluster_chain(readme.first_cluster).unwrap();
        assert_eq!(chain.len(), 1);
        assert!(chain[0] >= 2);
        // Bad boot sector rejected.
        let bad_path = dir.join("bad.img");
        let mut bad = std::fs::read(&path).unwrap();
        bad[510] = 0;
        bad[511] = 0;
        std::fs::write(&bad_path, &bad[..512]).unwrap();
        assert!(FatVolume::open(&bad_path.to_string_lossy(), 0, -1).is_err());
    }
}

// ---------------------------------------------------------------------------
// coverage (test_coverage.py)
// ---------------------------------------------------------------------------

#[test]
fn coverage_classify_and_strings() {
    let kind = |name: &str, data: &[u8]| {
        classify_rom_file(name, data)
            .get("kind")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(kind("a.dll", b"MZ\0\0\0\0\0\0\0\0\0\0"), "pe");
    assert_eq!(kind("a.wav", b"RIFF\0\0\0\0\0\0\0\0\0\0"), "wav");
    assert_eq!(kind("a.bmp", b"BM\0\0\0\0\0\0\0\0\0\0"), "bmp");
    assert_eq!(kind("a.jpg", b"\xff\xd8\xff\xe0"), "jpeg");
    assert_eq!(kind("a.ttf", b"\x00\x01\x00\x00\0\0\0\0\0\0\0\0"), "ttf");
    assert_eq!(kind("a.ini", b"[section]\r\nkey=1\r\n"), "ini-text");

    let mut data = b"hello world\0".to_vec();
    data.extend_from_slice(&utf16("World!"));
    let got = extract_pe_strings(&data, 6, 200);
    assert!(got.get("ascii_count").unwrap().as_i64().unwrap() >= 1);
    assert!(got.get("utf16_count").unwrap().as_i64().unwrap() >= 1);
}

#[test]
fn coverage_diag_nk_search() {
    let result = search_diag_nk(Some(&[]), true);
    assert_eq!(
        result.get("diagnostic_nk_found").unwrap().as_bool(),
        Some(false)
    );
    assert!(result
        .get("conclusion")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("No separate diagnostic NK"));
    let rows = vec![
        Json::Obj(vec![
            ("path".into(), Json::str("\\DIAGAPP.EXE")),
            ("size".into(), Json::int(10)),
            ("partition".into(), Json::int(0)),
        ]),
        Json::Obj(vec![
            ("path".into(), Json::str("\\BOOK\\Anne_Frank.zbf")),
            ("size".into(), Json::int(10)),
            ("partition".into(), Json::int(0)),
        ]),
        Json::Obj(vec![
            ("path".into(), Json::str("\\BOOK\\Frankenstein.zbf")),
            ("size".into(), Json::int(1)),
            ("partition".into(), Json::int(0)),
        ]),
    ];
    let result = search_diag_nk(Some(&rows), true);
    let hits = result.get("name_hits").unwrap().as_arr().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].get("path").unwrap().as_str(), Some("\\DIAGAPP.EXE"));
    // Degraded: no FAT partitions.
    let result = search_diag_nk(None, false);
    assert_eq!(result.get("status").unwrap().as_str(), Some("not-examined"));
}

#[test]
fn coverage_scan_fat_pes_by_header() {
    let mut mz = b"MZ".to_vec();
    mz.extend(vec![0u8; 200]);
    let data_bin = [1u8, 2, 3, 4].repeat(50);
    let spec: Vec<(&str, &[u8], bool, bool, bool)> = vec![
        ("REAL.BIN", &mz, false, false, false),
        ("DATA.BIN", &data_bin, false, false, false),
        ("NOTE.TXT", b"plain text here", false, false, false),
    ];
    let vol = build_fat_image(16, &spec);
    let sectors = (vol.len() + 511) / 512;
    let mut mbr = vec![0u8; 512];
    mbr[0x1BE + 4] = 0x0E;
    put_u32(&mut mbr, 0x1BE + 8, 1);
    put_u32(&mut mbr, 0x1BE + 12, sectors as u32);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let dir = temp_dir("scanfat");
    let path = dir.join("emmc.img");
    let mut image = mbr;
    image.extend_from_slice(&vol);
    std::fs::write(&path, &image).unwrap();
    let result = scan_fat_pes(&path.to_string_lossy()).unwrap();
    assert_eq!(result.get("files_scanned").unwrap().as_i64(), Some(3));
    let pe_files = result.get("pe_files").unwrap().as_arr().unwrap();
    assert_eq!(pe_files.len(), 1);
    assert!(pe_files[0]
        .get("path")
        .unwrap()
        .as_str()
        .unwrap()
        .to_uppercase()
        .contains("REAL.BIN"));
    assert_eq!(
        result.get("ext_pe_like_but_not_pe").unwrap().as_i64(),
        Some(1)
    );
}

// ---------------------------------------------------------------------------
// sdapp (test_pelink_sdapp.py SD-app half)
// ---------------------------------------------------------------------------

fn fake_pe() -> Vec<u8> {
    // Minimal PE32 the gate parser accepts: MZ, PE sig, 0xE0 opt
    // header, one .text section covering the entry point, .pdata.
    let mut exe = vec![0u8; 0x2000];
    exe[0..2].copy_from_slice(b"MZ");
    put_u32(&mut exe, 0x3C, 0x80);
    exe[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut exe, 0x80 + 6, 2); // nsec
    put_u16(&mut exe, 0x80 + 20, 0xE0); // optsz
    let opt = 0x80 + 24;
    put_u16(&mut exe, opt, 0x10B);
    put_u32(&mut exe, opt + 16, 0x1000); // entry RVA
    put_u32(&mut exe, opt + 92, 0x10); // NumberOfRvaAndSizes
    let sec = opt + 0xE0;
    exe[sec..sec + 5].copy_from_slice(b".text");
    put_u32(&mut exe, sec + 8, 0x1000); // vsize
    put_u32(&mut exe, sec + 12, 0x1000); // va
    put_u32(&mut exe, sec + 16, 0x1000); // raw size
    put_u32(&mut exe, sec + 20, 0x400); // raw ptr
    let sec2 = sec + 40;
    exe[sec2..sec2 + 6].copy_from_slice(b".pdata");
    put_u32(&mut exe, sec2 + 8, 0x100);
    put_u32(&mut exe, sec2 + 12, 0x2000);
    put_u32(&mut exe, sec2 + 16, 0x100);
    put_u32(&mut exe, sec2 + 20, 0x1400);
    for i in 0x400..0x2000 {
        exe[i] = (i & 0xFF) as u8;
    }
    exe
}

#[test]
fn sdapp_blr_gate() {
    let exe = fake_pe();
    let g = gate_inputs(&exe).unwrap();
    assert_eq!(g.size, exe.len());
    assert_eq!(g.entry_off, 0x400);
    assert_eq!(g.pdata_raw, 0x1400);
    let blr = build_blr(&exe).unwrap();
    assert_eq!(blr.len(), 0x400);
    assert!(verify_blr(&exe, &blr).unwrap());
    let mut bad = blr.clone();
    bad[0x100] ^= 1;
    assert!(verify_blr(&exe, &bad).is_err());
    assert!(gate_inputs(b"not a pe").is_err());
    assert_eq!(build_cfg(800, 480).len(), 8);
    assert_eq!(
        build_cfg(800, 480),
        vec![0x20, 0x03, 0xE0, 0x01, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert!(build_index_din().is_empty());
}

#[test]
fn sdapp_folder_and_sdimg() {
    let exe = fake_pe();
    let dir = temp_dir("sdapp");
    let folder = dir.join("KitTest");
    build_app_folder(&exe, &folder, (800, 480)).unwrap();
    for name in ["AppMain.exe", "AppMain.cfg", "index.din", "AppMain.blr"] {
        assert!(folder.join(name).exists(), "{name}");
    }
    if which("mformat").is_none() {
        return; // mtools not available (Python test skips too)
    }
    let img = dir.join("sd.img");
    make_sdimg(&folder, &img, 256, "SD").unwrap();
    assert!(img.exists());
    let mut vol = FatVolume::open(&img.to_string_lossy(), 0, -1).unwrap();
    let paths: Vec<String> =
        vol.walk().unwrap().iter().map(|e| e.path.clone()).collect();
    assert!(
        paths.contains(&"\\アプリ\\KitTest\\AppMain.exe".to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&"\\アプリ\\KitTest\\AppMain.blr".to_string()));
    assert!(!paths.contains(&"\\KitTest\\AppMain.exe".to_string()));
}

fn which(prog: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(prog);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// CLI validation (test_cli_robustness.py / test_cli.py surface)
// ---------------------------------------------------------------------------

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_wince-core"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn cli_validation_errors() {
    let (rc, _, err) = run_cli(&["analyze", "/nonexistent.img", "--out", "/tmp/x"]);
    assert_eq!(rc, 2);
    assert!(err.contains("image not found"), "{err}");
    let (rc, _, err) = run_cli(&["bogus"]);
    assert_eq!(rc, 2);
    assert!(err.contains("invalid choice"), "{err}");
    let (rc, _, _) = run_cli(&[]);
    assert_eq!(rc, 2);
    let dir = temp_dir("cli");
    let img = dir.join("zeros.bin");
    std::fs::write(&img, vec![0u8; 512]).unwrap();
    let img_s = img.to_string_lossy().into_owned();
    let out_s = dir.join("out").to_string_lossy().into_owned();
    // Unknown stage, conflicting flags, bad screen, negative limit.
    let (rc, _, err) =
        run_cli(&["analyze", &img_s, "--out", &out_s, "--only", "bogus"]);
    assert_eq!(rc, 2);
    assert!(err.contains("unknown stage"), "{err}");
    let (rc, _, err) = run_cli(&[
        "analyze", &img_s, "--out", &out_s, "--only", "parse", "--from",
        "parse",
    ]);
    assert_eq!(rc, 2);
    assert!(err.contains("conflict"), "{err}");
    let (rc, _, err) =
        run_cli(&["analyze", &img_s, "--out", &out_s, "--screen", "big"]);
    assert_eq!(rc, 2);
    assert!(err.contains("--screen"), "{err}");
    let (rc, _, err) = run_cli(&[
        "analyze",
        &img_s,
        "--out",
        &out_s,
        "--limit-modules",
        "-1",
    ]);
    assert_eq!(rc, 2);
    assert!(err.contains("negative"), "{err}");
    // info on non-ROM: detailed detection error, exit 2.
    let (rc, _, err) = run_cli(&["info", &img_s, "--out", &out_s]);
    assert_eq!(rc, 2);
    assert!(err.contains("input detection: kind=unknown"), "{err}");
    // strip-nand bad geometry.
    let (rc, _, err) = run_cli(&[
        "strip-nand",
        &img_s,
        "--out",
        &out_s,
        "--nand-geometry",
        "1234+56",
    ]);
    assert_eq!(rc, 2);
    assert!(err.contains("geometry"), "{err}");
}

#[test]
fn cli_strip_nand_synthetic() {
    let dir = temp_dir("stripnand");
    let img = dir.join("nand.bin");
    let mut data: Vec<u8> = Vec::new();
    for p in 0..128u8 {
        data.extend(vec![p; 2048]);
        data.extend(vec![0xFF; 64]);
    }
    std::fs::write(&img, &data).unwrap();
    let out = dir.join("stripped.bin");
    let (rc, stdout, _) = run_cli(&[
        "strip-nand",
        &img.to_string_lossy(),
        "--out",
        &out.to_string_lossy(),
        "--nand-geometry",
        "2048+64",
    ]);
    assert_eq!(rc, 0, "{stdout}");
    let stripped = std::fs::read(&out).unwrap();
    assert_eq!(stripped.len(), 128 * 2048);
    assert_eq!(stripped[0], 0);
    assert_eq!(stripped[2048], 1);
    assert_eq!(*stripped.last().unwrap(), 127);
}

fn _unused(_p: &Path) {}
