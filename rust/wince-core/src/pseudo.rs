//! Pseudo-dynamic layer: Rust port of
//! `extract/layers/pseudo_dynamic.py` with a built-in ARMv5TEJ
//! interpreter replacing Unicorn (no external emulator). The
//! observation protocol (two seeded runs, rescue families,
//! executed read-before-write, stub/demand-page handling, cycle
//! detection, detail/stats shapes) mirrors the Python original.

use crate::infer::stream_entry_verb;
use crate::infer::{evidence_of, farr, fi, fs, obj, set_evidence, sorted_keys};
use crate::model::{parse_prototype, Json};
use crate::pdata::parse_pdata;
use crate::pe::parse_pe;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

pub const STACK_BASE: u32 = 0x5000_0000;
pub const SCRATCH_BASE: u32 = 0x6000_0000;
pub const RET_ADDR: u32 = 0x7000_0000;
pub const KDATA_BASE: u32 = 0xFFFF_C800;
const ENTRY_SP: u32 = STACK_BASE + 32768;
const MAX_INSNS: u64 = 4000;
const MAX_STUB_CALLS: usize = 128;
const MAX_DEMAND_PAGES: usize = 64;
const MAX_STACK_ARGS: i64 = 16;
const BLOCK_SUBSTRINGS: &[&str] = &[
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "forwarder:",
    "qemu:arity-measured-",
    "qemu:arity-capacity-",
];

// ---------------------------------------------------------------------------
// SHA-256 (cache keys / image digest)
// ---------------------------------------------------------------------------

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Sparse paged memory with copy-on-write template sharing
// ---------------------------------------------------------------------------

type Page = Rc<RefCell<Box<[u8; 4096]>>>;

#[derive(Clone, Default)]
pub struct Memory {
    pages: HashMap<u32, Page>,
    /// Mapped ranges (page aligned), for fetch/access validity.
    /// The end is u64 so the 0xFFFFF000 page does not wrap to 0.
    mapped: Vec<(u32, u64)>,
}

impl Memory {
    fn map(&mut self, base: u32, size: u32) -> bool {
        // Unicorn maps the exact [base, base+size) range, even
        // when base is not page aligned (KDATA at 0xFFFFC800).
        let lo = base;
        let hi = (base as u64 + size as u64).min(0x1_0000_0000);
        if self
            .mapped
            .iter()
            .any(|(a, b)| (lo as u64) < *b && (*a as u64) < hi)
        {
            return false;
        }
        self.mapped.push((lo, hi));
        true
    }
    fn is_mapped(&self, addr: u32) -> bool {
        self.mapped
            .iter()
            .any(|(a, b)| *a <= addr && (addr as u64) < *b)
    }
    fn write_bytes(&mut self, mut addr: u32, data: &[u8]) {
        let mut off = 0usize;
        while off < data.len() {
            let page_no = addr & !0xFFF;
            let page_off = (addr & 0xFFF) as usize;
            let n = (4096 - page_off).min(data.len() - off);
            let page = self
                .pages
                .entry(page_no)
                .or_insert_with(|| Rc::new(RefCell::new(Box::new([0u8; 4096]))));
            if Rc::strong_count(page) > 1 {
                let copy = Box::new(*page.borrow().as_ref());
                *page = Rc::new(RefCell::new(copy));
            }
            page.borrow_mut()[page_off..page_off + n]
                .copy_from_slice(&data[off..off + n]);
            addr = addr.wrapping_add(n as u32);
            off += n;
        }
    }
    fn read_byte(&self, addr: u32) -> u8 {
        match self.pages.get(&(addr & !0xFFF)) {
            Some(p) => p.borrow()[(addr & 0xFFF) as usize],
            None => 0,
        }
    }
    fn read_bytes(&self, addr: u32, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.read_byte(addr.wrapping_add(i as u32));
        }
    }
    fn read_u32_raw(&self, addr: u32) -> u32 {
        let mut b = [0u8; 4];
        self.read_bytes(addr, &mut b);
        u32::from_le_bytes(b)
    }
}

// ---------------------------------------------------------------------------
// Machine template (module mapping + scratch fill)
// ---------------------------------------------------------------------------

pub struct MachineTemplate {
    mem: Memory,
    ranges: Vec<(u32, u32)>,
    noncode: Vec<(u32, u64)>,
}

fn parsed_module(data: &[u8]) -> Option<(u32, u32, Vec<(u32, Vec<u8>, u32, u32, u32)>)> {
    let pe = parse_pe(data).ok()?;
    let base = pe.image_base;
    let mut extent = 0u32;
    for s in &pe.sections {
        extent = extent.max(
            s.virtual_address
                .wrapping_add(s.virtual_size.max(s.raw_size)),
        );
    }
    let size = extent.wrapping_add(65535) / 65536 * 65536;
    let sections = pe
        .sections
        .iter()
        .map(|sec| {
            let raw = data
                .get(sec.raw_offset as usize..(sec.raw_offset + sec.raw_size) as usize)
                .map(|b| b.to_vec())
                .unwrap_or_default();
            (
                sec.virtual_address,
                raw,
                sec.characteristics,
                sec.virtual_size,
                sec.raw_size,
            )
        })
        .collect();
    Some((base, size, sections))
}

fn pack_u32s(vals: &[u32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn pattern_blob(pat: &[u8], n: usize) -> Vec<u8> {
    let mut blob = Vec::with_capacity(n);
    while blob.len() < n {
        blob.extend_from_slice(pat);
    }
    blob.truncate(n);
    blob
}

pub fn build_machine(modules: &[(String, &[u8])], scratch_fill: &str) -> MachineTemplate {
    let mut mem = Memory::default();
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let noncode: Vec<(u32, u64)> = vec![
        (0, 4096),
        (STACK_BASE, STACK_BASE as u64 + 65536),
        (SCRATCH_BASE, SCRATCH_BASE as u64 + 65536),
        (KDATA_BASE, KDATA_BASE as u64 + 4096),
        (0xFFFF_F000, 0x1_0000_0000u64),
    ];
    for (_name, data) in modules {
        let (base, size, sections) = match parsed_module(data) {
            Some(v) => v,
            None => continue,
        };
        if base == 0 || size == 0 {
            continue;
        }
        let lo = base & 0xFFFF_0000;
        let hi = lo.wrapping_add(size);
        if ranges.iter().any(|(a, b)| !(hi <= *a || lo >= *b)) {
            continue;
        }
        if !mem.map(lo, size) {
            continue;
        }
        for (s_va, raw, _s_chars, _s_vsize, _s_rsize) in &sections {
            if !raw.is_empty() {
                mem.write_bytes(base.wrapping_add(*s_va), raw);
            }
        }
        ranges.push((lo, hi));
    }
    ranges.sort();
    for b in [STACK_BASE, SCRATCH_BASE, RET_ADDR] {
        mem.map(b, 65536);
    }
    let stack_seed: Vec<u32> = (0..8).map(|i| SCRATCH_BASE + 256 + i * 256).collect();
    mem.write_bytes(STACK_BASE + 32768, &pack_u32s(&stack_seed));
    mem.map(0, 4096);
    mem.map(KDATA_BASE, 4096);
    mem.map(0xFFFF_F000, 4096);
    let mut template = MachineTemplate {
        mem,
        ranges,
        noncode,
    };
    apply_scratch_fill(&mut template.mem, modules, scratch_fill);
    template
}

/// Scratch-fill variant of a base template: pages are shared
/// copy-on-write with the base, only the scratch region, seeded
/// writable sections and KDATA are rewritten.
pub fn machine_variant(
    base: &MachineTemplate,
    modules: &[(String, &[u8])],
    scratch_fill: &str,
) -> MachineTemplate {
    let mut template = MachineTemplate {
        mem: base.mem.clone(),
        ranges: base.ranges.clone(),
        noncode: base.noncode.clone(),
    };
    apply_scratch_fill(&mut template.mem, modules, scratch_fill);
    template
}

fn apply_scratch_fill(mem: &mut Memory, modules: &[(String, &[u8])], scratch_fill: &str) {
    if scratch_fill == "seed1" || scratch_fill == "seedptr" {
        // Seeded writable non-executable sections, in module order
        // with the same overlap skipping as build_machine.
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for (_name, data) in modules {
            let (base, size, sections) = match parsed_module(data) {
                Some(v) => v,
                None => continue,
            };
            if base == 0 || size == 0 {
                continue;
            }
            let lo = base & 0xFFFF_0000;
            let hi = lo.wrapping_add(size);
            if ranges.iter().any(|(a, b)| !(hi <= *a || lo >= *b)) {
                continue;
            }
            ranges.push((lo, hi));
            for (s_va, _raw, s_chars, s_vsize, s_rsize) in &sections {
                if s_chars & 0x8000_0000 != 0 && s_chars & 0x2000_0000 == 0 {
                    let n = (*s_vsize).max(*s_rsize) as usize;
                    if n > 0 {
                        let zero_obj = SCRATCH_BASE + 61440;
                        let pat = if scratch_fill == "seed1" {
                            pack_u32s(&[1])
                        } else {
                            pack_u32s(&[1, zero_obj, 1, zero_obj])
                        };
                        let blob = pattern_blob(&pat, n);
                        mem.write_bytes(base.wrapping_add(*s_va), &blob);
                    }
                }
            }
        }
    }
    let zero_obj = SCRATCH_BASE + 61440;
    match scratch_fill {
        "zero" => mem.write_bytes(SCRATCH_BASE, &[0u8; 65536]),
        "object" | "seed1" | "seedptr" => {
            let pat = pack_u32s(&[256, 1, zero_obj, zero_obj, 1, 0, 65, 0]);
            let blob = pattern_blob(&pat, 61440);
            mem.write_bytes(SCRATCH_BASE, &blob);
            mem.write_bytes(zero_obj, &[0u8; 4096]);
        }
        "vtable" => {
            let cb = SCRATCH_BASE + 59392;
            let pat = pack_u32s(&[256, 1, cb, cb, 1, 0, 65, 0]);
            let blob = pattern_blob(&pat, 61440);
            mem.write_bytes(SCRATCH_BASE, &blob);
            mem.write_bytes(zero_obj, &pack_u32s(&vec![cb; 1024]));
        }
        "ones" => mem.write_bytes(SCRATCH_BASE, &pack_u32s(&vec![1; 16384])),
        "string" => mem.write_bytes(SCRATCH_BASE, &pack_u32s(&vec![65; 16384])),
        _ => mem.write_bytes(
            SCRATCH_BASE,
            &pack_u32s(&vec![SCRATCH_BASE; 16384]),
        ),
    }
    if scratch_fill == "seed1" || scratch_fill == "seedptr" {
        let pat = if scratch_fill == "seed1" {
            pack_u32s(&[1])
        } else {
            pack_u32s(&[1, zero_obj, 1, zero_obj])
        };
        let blob = pattern_blob(&pat, 4096);
        mem.write_bytes(KDATA_BASE, &blob);
    }
}

fn in_ranges(addr: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|(lo, hi)| *lo <= addr && addr < *hi)
}

fn cond_passes(cond: u32, cpsr: u32) -> bool {
    let n = cpsr & (1 << 31) != 0;
    let z = cpsr & (1 << 30) != 0;
    let c = cpsr & (1 << 29) != 0;
    let v = cpsr & (1 << 28) != 0;
    match cond {
        0 => z,
        1 => !z,
        2 => c,
        3 => !c,
        4 => n,
        5 => !n,
        6 => v,
        7 => !v,
        8 => c && !z,
        9 => !c || z,
        10 => n == v,
        11 => n != v,
        12 => !z && n == v,
        13 => z || n != v,
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// CPU
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Fault {
    ReadUnmapped(u32),
    WriteUnmapped(u32),
    FetchUnmapped(u32),
    Undefined,
    Swi(u32),
}

struct Cpu {
    regs: [u32; 16],
    cpsr: u32,
    thumb: bool,
    mem: Memory,
    // observation hooks
    write_journal: Vec<(u32, u32, u32)>,
    stack_read: BTreeSet<i64>,
    stack_written: BTreeSet<i64>,
}

impl Cpu {
    fn reg(&self, r: u32, pc: u32) -> u32 {
        if r == 15 {
            pc.wrapping_add(if self.thumb { 4 } else { 8 })
        } else {
            self.regs[r as usize]
        }
    }
    fn set_reg(&mut self, r: u32, v: u32) {
        if r != 15 {
            self.regs[r as usize] = v;
        }
    }
    fn flag_c(&self) -> bool {
        self.cpsr & (1 << 29) != 0
    }
    fn set_nz(&mut self, v: u32) {
        self.cpsr &= !(0b11 << 30);
        if v & 0x8000_0000 != 0 {
            self.cpsr |= 1 << 31;
        }
        if v == 0 {
            self.cpsr |= 1 << 30;
        }
    }
    fn set_c(&mut self, c: bool) {
        if c {
            self.cpsr |= 1 << 29;
        } else {
            self.cpsr &= !(1 << 29);
        }
    }
    fn set_v(&mut self, v: bool) {
        if v {
            self.cpsr |= 1 << 28;
        } else {
            self.cpsr &= !(1 << 28);
        }
    }

    fn check_mapped(&self, addr: u32, size: u32, write: bool) -> Result<(), Fault> {
        // Unicorn faults on the first unmapped byte's page; the
        // reported address is the access address.
        let mut a = addr;
        let end = addr.wrapping_add(size);
        loop {
            if !self.mem.is_mapped(a) {
                return Err(if write {
                    Fault::WriteUnmapped(addr)
                } else {
                    Fault::ReadUnmapped(addr)
                });
            }
            let next_page = (a & !0xFFF).wrapping_add(4096);
            if next_page >= end || next_page <= a {
                return Ok(());
            }
            a = next_page;
        }
    }

    fn read_mem(&mut self, addr: u32, size: u32) -> Result<u32, Fault> {
        self.check_mapped(addr, size, false)?;
        // stack-arg read tracking (hook range ENTRY_SP..+64)
        let lo = addr.max(ENTRY_SP);
        let hi = addr
            .wrapping_add(size)
            .min(ENTRY_SP + 4 * MAX_STACK_ARGS as u32);
        if lo < hi {
            for a in lo..hi {
                let slot = ((a - ENTRY_SP) / 4) as i64;
                if (0..MAX_STACK_ARGS).contains(&slot)
                    && !self.stack_written.contains(&slot)
                {
                    self.stack_read.insert(slot);
                }
            }
        }
        let mut buf = [0u8; 4];
        self.mem.read_bytes(addr, &mut buf[..size as usize]);
        Ok(u32::from_le_bytes(buf))
    }

    fn write_mem(&mut self, addr: u32, size: u32, value: u32) -> Result<(), Fault> {
        self.check_mapped(addr, size, true)?;
        let old = {
            let mut buf = [0u8; 4];
            self.mem.read_bytes(addr, &mut buf[..size as usize]);
            u32::from_le_bytes(buf)
        };
        self.write_journal.push((addr, size, old));
        let lo = addr.max(ENTRY_SP);
        let hi = addr
            .wrapping_add(size)
            .min(ENTRY_SP + 4 * MAX_STACK_ARGS as u32);
        if lo < hi {
            for a in lo..hi {
                self.stack_written.insert(((a - ENTRY_SP) / 4) as i64);
            }
        }
        self.mem
            .write_bytes(addr, &value.to_le_bytes()[..size as usize]);
        Ok(())
    }

    /// Barrel shifter: returns (value, carry_out).
    fn shift(&self, value: u32, shift_type: u32, amount: u32, by_reg: bool) -> (u32, bool) {
        let c = self.flag_c();
        match shift_type {
            0 => {
                // LSL
                if amount == 0 {
                    (value, c)
                } else if amount < 32 {
                    (value << amount, value >> (32 - amount) & 1 != 0)
                } else if amount == 32 {
                    (0, value & 1 != 0)
                } else {
                    (0, false)
                }
            }
            1 => {
                // LSR; imm amount 0 means 32
                let amount = if !by_reg && amount == 0 { 32 } else { amount };
                if amount == 0 {
                    (value, c)
                } else if amount < 32 {
                    (value >> amount, value >> (amount - 1) & 1 != 0)
                } else if amount == 32 {
                    (0, value >> 31 & 1 != 0)
                } else {
                    (0, false)
                }
            }
            2 => {
                // ASR; imm amount 0 means 32
                let amount = if !by_reg && amount == 0 { 32 } else { amount };
                if amount == 0 {
                    (value, c)
                } else if amount < 32 {
                    (
                        ((value as i32) >> amount) as u32,
                        value >> (amount - 1) & 1 != 0,
                    )
                } else {
                    let sign = value >> 31 & 1 != 0;
                    (if sign { 0xFFFF_FFFF } else { 0 }, sign)
                }
            }
            _ => {
                // ROR / RRX
                if amount == 0 {
                    if by_reg {
                        (value, c)
                    } else {
                        // RRX
                        (((c as u32) << 31) | (value >> 1), value & 1 != 0)
                    }
                } else {
                    let amount = amount % 32;
                    if amount == 0 {
                        (value, value >> 31 & 1 != 0)
                    } else {
                        let v = value.rotate_right(amount);
                        (v, v >> 31 & 1 != 0)
                    }
                }
            }
        }
    }

    fn add_with_carry(&mut self, a: u32, b: u32, carry_in: bool, set_flags: bool) -> u32 {
        let sum = a as u64 + b as u64 + carry_in as u64;
        let result = sum as u32;
        if set_flags {
            self.set_nz(result);
            self.set_c(sum >> 32 != 0);
            let overflow = ((a ^ result) & (b ^ result)) >> 31 & 1 != 0;
            self.set_v(overflow);
        }
        result
    }

    /// Execute one ARM instruction at `pc`. Returns next pc
    /// (with thumb bit in bit0 when switching).
    fn exec_arm(&mut self, pc: u32, word: u32) -> Result<u32, Fault> {
        let cond = word >> 28;
        if cond == 0xF {
            // PLD/PLI (preload hints): NOP on ARM926.
            if word & 0xFF70_F000 == 0xF550_F000
                || word & 0xFF70_F000 == 0xF450_F000
            {
                return Ok(pc.wrapping_add(4));
            }
            // BLX immediate / undefined space
            if word >> 25 & 0x7 == 0b101 {
                let h = word >> 24 & 1;
                let imm = ((word & 0x00FF_FFFF) as i32) << 8 >> 6;
                let target = (pc.wrapping_add(8) as i32)
                    .wrapping_add(imm)
                    .wrapping_add((h as i32) << 1) as u32;
                self.regs[14] = pc.wrapping_add(4);
                self.thumb = true;
                return Ok(target | 1);
            }
            return Err(Fault::Undefined);
        }
        if !cond_passes(cond, self.cpsr) {
            return Ok(pc.wrapping_add(4));
        }
        let op1 = word >> 25 & 0x7;
        match op1 {
            0b000 | 0b001 => self.exec_dp_misc(pc, word),
            0b010 | 0b011 => {
                if op1 == 0b011 && word & 0x10 != 0 {
                    return Err(Fault::Undefined);
                }
                self.exec_load_store(pc, word)
            }
            0b100 => self.exec_load_store_multi(pc, word),
            0b101 => {
                // B / BL
                let link = word >> 24 & 1 != 0;
                let imm = ((word & 0x00FF_FFFF) as i32) << 8 >> 6;
                let target = (pc.wrapping_add(8) as i32).wrapping_add(imm) as u32;
                if link {
                    self.regs[14] = pc.wrapping_add(4);
                }
                Ok(target)
            }
            0b110 => {
                // Coprocessor load/store: approximate as undefined
                // (QEMU ARM926 traps most; CP15 via MRC below).
                Err(Fault::Undefined)
            }
            _ => {
                // 0b111: coproc / SWI
                if word >> 24 & 0xF == 0xF {
                    return Err(Fault::Swi(word & 0x00FF_FFFF));
                }
                if word & 0x10 != 0 {
                    // MRC/MCR
                    let rd = word >> 12 & 0xF;
                    if word >> 20 & 1 != 0 {
                        // MRC: read coproc reg -> rd (approx 0;
                        // CP15 ID registers read as 0 in QEMU
                        // for many, main ID differs)
                        self.set_reg(rd, 0);
                        if rd == 15 {
                            // APSR_nzcv update from value 0
                            self.set_nz(0);
                            self.set_c(false);
                            self.set_v(false);
                        }
                    }
                    return Ok(pc.wrapping_add(4));
                }
                Err(Fault::Undefined)
            }
        }
    }

    fn exec_dp_misc(&mut self, pc: u32, word: u32) -> Result<u32, Fault> {
        let next = pc.wrapping_add(4);
        // BX / BLX register
        if word & 0x0FFF_FFF0 == 0x012F_FF10 || word & 0x0FFF_FFF0 == 0x012F_FF30 {
            let rm = word & 0xF;
            let target = self.reg(rm, pc);
            if word & 0x20 != 0 {
                self.regs[14] = next;
            }
            self.thumb = target & 1 != 0;
            return Ok(target);
        }
        // BKPT
        if word & 0x0FF0_00F0 == 0x0120_0070 {
            return Err(Fault::Swi(0));
        }
        // MRS / MSR
        if word & 0x0FBF_0FFF == 0x010F_0000 {
            let rd = word >> 12 & 0xF;
            self.set_reg(rd, self.cpsr);
            return Ok(next);
        }
        if word & 0x0FBF_0FFF == 0x012F_0000 {
            // MSR cpsr fields, rm (approx: flags field only
            // matters for observation)
            let rm = word & 0xF;
            let mask = word >> 16 & 0xF;
            let v = self.reg(rm, pc);
            if mask & 0x8 != 0 {
                self.cpsr = (self.cpsr & 0x0FFF_FFFF) | (v & 0xF000_0000);
            }
            if mask & 0x1 != 0 {
                self.cpsr = (self.cpsr & !0xFF) | (v & 0xFF);
            }
            return Ok(next);
        }
        if word & 0x0DBF_F000 == 0x0320_F000 || word & 0x0DBF_F000 == 0x0360_F000 {
            // MSR cpsr fields, #imm
            let imm = (word & 0xFF).rotate_right(2 * (word >> 8 & 0xF));
            let mask = word >> 16 & 0xF;
            if mask & 0x8 != 0 {
                self.cpsr = (self.cpsr & 0x0FFF_FFFF) | (imm & 0xF000_0000);
            }
            if mask & 0x1 != 0 {
                self.cpsr = (self.cpsr & !0xFF) | (imm & 0xFF);
            }
            return Ok(next);
        }
        // CLZ
        if word & 0x0FFF_0FF0 == 0x016F_0F10 {
            let rd = word >> 12 & 0xF;
            let rm = word & 0xF;
            let v = self.reg(rm, pc);
            self.set_reg(rd, v.leading_zeros());
            return Ok(next);
        }
        // Multiply / extra load-store / swap space
        if word >> 25 & 0x7 == 0 && word & 0x90 == 0x90 {
            return self.exec_mul_extra(pc, word);
        }
        // Data processing
        let imm_op = word >> 25 & 1 != 0;
        let opcode = word >> 21 & 0xF;
        let set_flags = word >> 20 & 1 != 0;
        let rn = word >> 16 & 0xF;
        let rd = word >> 12 & 0xF;
        let (op2, shifter_carry) = if imm_op {
            let imm = (word & 0xFF).rotate_right(2 * (word >> 8 & 0xF));
            let carry = if word >> 8 & 0xF == 0 {
                self.flag_c()
            } else {
                imm >> 31 & 1 != 0
            };
            (imm, carry)
        } else {
            let rm = word & 0xF;
            let shift_type = word >> 5 & 0x3;
            let rm_val = self.reg(rm, pc);
            if word & 0x10 != 0 {
                // register shift amount
                if word & 0x80 != 0 {
                    return Err(Fault::Undefined);
                }
                let rs = word >> 8 & 0xF;
                let amount = self.reg(rs, pc) & 0xFF;
                self.shift(rm_val, shift_type, amount, true)
            } else {
                let amount = word >> 7 & 0x1F;
                self.shift(rm_val, shift_type, amount, false)
            }
        };
        let op1 = self.reg(rn, pc);
        let c = self.flag_c();
        let mut result: u32 = 0;
        let mut write = true;
        match opcode {
            0x0 => {
                result = op1 & op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
            0x1 => {
                result = op1 ^ op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
            0x2 => result = self.add_with_carry(op1, !op2, true, set_flags),
            0x3 => result = self.add_with_carry(op2, !op1, true, set_flags),
            0x4 => result = self.add_with_carry(op1, op2, false, set_flags),
            0x5 => result = self.add_with_carry(op1, op2, c, set_flags),
            0x6 => result = self.add_with_carry(op1, !op2, c, set_flags),
            0x7 => result = self.add_with_carry(op2, !op1, c, set_flags),
            0x8 => {
                write = false;
                if set_flags {
                    let r = op1 & op2;
                    self.set_nz(r);
                    self.set_c(shifter_carry);
                }
            }
            0x9 => {
                write = false;
                if set_flags {
                    let r = op1 ^ op2;
                    self.set_nz(r);
                    self.set_c(shifter_carry);
                }
            }
            0xA => {
                write = false;
                if set_flags {
                    self.add_with_carry(op1, !op2, true, true);
                }
            }
            0xB => {
                write = false;
                if set_flags {
                    self.add_with_carry(op1, op2, false, true);
                }
            }
            0xC => {
                result = op1 | op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
            0xD => {
                result = op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
            0xE => {
                result = op1 & !op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
            _ => {
                result = !op2;
                if set_flags {
                    self.set_nz(result);
                    self.set_c(shifter_carry);
                }
            }
        }
        if write {
            if rd == 15 {
                self.thumb = result & 1 != 0;
                return Ok(result);
            }
            self.regs[rd as usize] = result;
        }
        Ok(next)
    }

    fn exec_mul_extra(&mut self, pc: u32, word: u32) -> Result<u32, Fault> {
        let next = pc.wrapping_add(4);
        let op = word >> 23 & 0x3;
        let kind = word >> 5 & 0x3;
        if op == 0 && kind == 0 {
            // MUL / MLA
            let accumulate = word >> 21 & 1 != 0;
            let set_flags = word >> 20 & 1 != 0;
            let rd = word >> 16 & 0xF;
            let rn = word >> 12 & 0xF;
            let rs = word >> 8 & 0xF;
            let rm = word & 0xF;
            let mut result = self
                .reg(rm, pc)
                .wrapping_mul(self.reg(rs, pc));
            if accumulate {
                result = result.wrapping_add(self.reg(rn, pc));
            }
            self.set_reg(rd, result);
            if set_flags {
                self.set_nz(result);
            }
            return Ok(next);
        }
        if op == 1 && kind == 0 {
            // UMULL/UMLAL/SMULL/SMLAL
            let signed = word >> 22 & 1 != 0;
            let accumulate = word >> 21 & 1 != 0;
            let set_flags = word >> 20 & 1 != 0;
            let rd_hi = word >> 16 & 0xF;
            let rd_lo = word >> 12 & 0xF;
            let rs = word >> 8 & 0xF;
            let rm = word & 0xF;
            let a = self.reg(rm, pc);
            let b = self.reg(rs, pc);
            let mut result: u64 = if signed {
                (a as i32 as i64).wrapping_mul(b as i32 as i64) as u64
            } else {
                (a as u64).wrapping_mul(b as u64)
            };
            if accumulate {
                let acc = ((self.reg(rd_hi, pc) as u64) << 32)
                    | self.reg(rd_lo, pc) as u64;
                result = result.wrapping_add(acc);
            }
            self.set_reg(rd_lo, result as u32);
            self.set_reg(rd_hi, (result >> 32) as u32);
            if set_flags {
                self.cpsr &= !(0b11 << 30);
                if result >> 63 & 1 != 0 {
                    self.cpsr |= 1 << 31;
                }
                if result == 0 {
                    self.cpsr |= 1 << 30;
                }
            }
            return Ok(next);
        }
        if word & 0x0FB0_0FF0 == 0x0100_0090 {
            // SWP / SWPB
            let byte = word >> 22 & 1 != 0;
            let rn = word >> 16 & 0xF;
            let rd = word >> 12 & 0xF;
            let rm = word & 0xF;
            let addr = self.reg(rn, pc);
            let size = if byte { 1 } else { 4 };
            let old = self.read_mem(addr, size)?;
            let value = self.reg(rm, pc);
            self.write_mem(addr, size, value)?;
            self.set_reg(rd, old);
            return Ok(next);
        }
        // Extra load/store: halfword / signed / double
        if kind == 0 {
            return Err(Fault::Undefined);
        }
        let pre = word >> 24 & 1 != 0;
        let up = word >> 23 & 1 != 0;
        let imm_off = word >> 22 & 1 != 0;
        let writeback = word >> 21 & 1 != 0;
        let load = word >> 20 & 1 != 0;
        let rn = word >> 16 & 0xF;
        let rd = word >> 12 & 0xF;
        let offset = if imm_off {
            ((word >> 4 & 0xF0) | (word & 0xF)) as u32
        } else {
            if word >> 8 & 0xF != 0 {
                return Err(Fault::Undefined);
            }
            self.reg(word & 0xF, pc)
        };
        let base = self.reg(rn, pc);
        let addr = if pre {
            if up {
                base.wrapping_add(offset)
            } else {
                base.wrapping_sub(offset)
            }
        } else {
            base
        };
        match (load, kind) {
            (false, 1) => {
                // STRH
                let v = self.reg(rd, pc);
                self.write_mem(addr & !1, 2, v)?;
            }
            (true, 1) => {
                // LDRH (unaligned: rotate like LDR in legacy mode
                // is unpredictable; QEMU aligns? use aligned read)
                let v = self.read_mem(addr & !1, 2)?;
                if rd == 15 {
                    self.thumb = v & 1 != 0;
                    if !pre || writeback {
                        self.set_reg(rn, if up {
                            base.wrapping_add(offset)
                        } else {
                            base.wrapping_sub(offset)
                        });
                    }
                    return Ok(v);
                }
                self.set_reg(rd, v);
            }
            (false, 2) => {
                // LDRD
                let lo = self.read_mem(addr & !3, 4)?;
                let hi = self.read_mem((addr & !3).wrapping_add(4), 4)?;
                self.set_reg(rd, lo);
                self.set_reg(rd + 1, hi);
            }
            (false, 3) => {
                // STRD
                let lo = self.reg(rd, pc);
                let hi = self.reg(rd + 1, pc);
                self.write_mem(addr & !3, 4, lo)?;
                self.write_mem((addr & !3).wrapping_add(4), 4, hi)?;
            }
            (true, 2) => {
                // LDRSB
                let v = self.read_mem(addr, 1)? as u8 as i8 as i32 as u32;
                self.set_reg(rd, v);
            }
            (true, 3) => {
                // LDRSH
                let v = self.read_mem(addr & !1, 2)? as u16 as i16 as i32 as u32;
                self.set_reg(rd, v);
            }
            _ => return Err(Fault::Undefined),
        }
        if !pre || writeback {
            let new_base = if up {
                base.wrapping_add(offset)
            } else {
                base.wrapping_sub(offset)
            };
            self.set_reg(rn, new_base);
        }
        Ok(next)
    }

    fn exec_load_store(&mut self, pc: u32, word: u32) -> Result<u32, Fault> {
        let next = pc.wrapping_add(4);
        let reg_off = word >> 25 & 1 != 0;
        let pre = word >> 24 & 1 != 0;
        let up = word >> 23 & 1 != 0;
        let byte = word >> 22 & 1 != 0;
        let writeback = word >> 21 & 1 != 0;
        let load = word >> 20 & 1 != 0;
        let rn = word >> 16 & 0xF;
        let rd = word >> 12 & 0xF;
        let offset = if reg_off {
            let rm = word & 0xF;
            let shift_type = word >> 5 & 0x3;
            let amount = word >> 7 & 0x1F;
            self.shift(self.reg(rm, pc), shift_type, amount, false).0
        } else {
            word & 0xFFF
        };
        let base = self.reg(rn, pc);
        let addr = if pre {
            if up {
                base.wrapping_add(offset)
            } else {
                base.wrapping_sub(offset)
            }
        } else {
            base
        };
        if load {
            let value = if byte {
                self.read_mem(addr, 1)?
            } else {
                // LDR unaligned rotates (legacy ARMv5 behavior)
                let aligned = addr & !3;
                let v = self.read_mem(aligned, 4)?;
                v.rotate_right(8 * (addr & 3))
            };
            if !pre || writeback {
                let new_base = if up {
                    base.wrapping_add(offset)
                } else {
                    base.wrapping_sub(offset)
                };
                if rn != rd {
                    self.set_reg(rn, new_base);
                }
            }
            if rd == 15 {
                self.thumb = value & 1 != 0;
                return Ok(value);
            }
            self.regs[rd as usize] = value;
        } else {
            let value = if rd == 15 {
                pc.wrapping_add(12)
            } else {
                self.regs[rd as usize]
            };
            if byte {
                self.write_mem(addr, 1, value)?;
            } else {
                self.write_mem(addr & !3, 4, value)?;
            }
            if !pre || writeback {
                let new_base = if up {
                    base.wrapping_add(offset)
                } else {
                    base.wrapping_sub(offset)
                };
                self.set_reg(rn, new_base);
            }
        }
        Ok(next)
    }

    fn exec_load_store_multi(&mut self, pc: u32, word: u32) -> Result<u32, Fault> {
        let next = pc.wrapping_add(4);
        let pre = word >> 24 & 1 != 0;
        let up = word >> 23 & 1 != 0;
        let _s_bit = word >> 22 & 1 != 0;
        let writeback = word >> 21 & 1 != 0;
        let load = word >> 20 & 1 != 0;
        let rn = word >> 16 & 0xF;
        let reglist = word & 0xFFFF;
        if reglist == 0 {
            // UNPREDICTABLE; QEMU treats as pc only list with
            // base +/- 0x40. Approximate: no transfer.
            return Ok(next);
        }
        let count = reglist.count_ones();
        let base = self.reg(rn, pc);
        let start = match (up, pre) {
            (true, false) => base,
            (true, true) => base.wrapping_add(4),
            (false, false) => base.wrapping_sub(4 * count - 4),
            (false, true) => base.wrapping_sub(4 * count),
        };
        let new_base = if up {
            base.wrapping_add(4 * count)
        } else {
            base.wrapping_sub(4 * count)
        };
        let mut addr = start;
        let mut jump: Option<u32> = None;
        for r in 0..16u32 {
            if reglist & (1 << r) == 0 {
                continue;
            }
            if load {
                let v = self.read_mem(addr & !3, 4)?;
                if r == 15 {
                    jump = Some(v);
                } else {
                    self.regs[r as usize] = v;
                }
            } else {
                let v = if r == 15 {
                    pc.wrapping_add(12)
                } else if r == rn && writeback && reglist & ((1 << r) - 1) != 0 {
                    // stored value is new base when rn not first
                    new_base
                } else {
                    self.regs[r as usize]
                };
                self.write_mem(addr & !3, 4, v)?;
            }
            addr = addr.wrapping_add(4);
        }
        if writeback {
            if !(load && reglist & (1 << rn) != 0) {
                self.set_reg(rn, new_base);
            }
        }
        if let Some(target) = jump {
            self.thumb = target & 1 != 0;
            return Ok(target);
        }
        Ok(next)
    }

    /// Execute one Thumb instruction at `pc` (even address).
    fn exec_thumb(&mut self, pc: u32, hw: u16) -> Result<u32, Fault> {
        let next = pc.wrapping_add(2);
        let op = hw >> 13;
        match op {
            0b000 => {
                if hw >> 11 & 0x3 == 0b11 {
                    // add/sub reg/imm3
                    let imm_op = hw >> 10 & 1 != 0;
                    let sub = hw >> 9 & 1 != 0;
                    let rn = (hw >> 3 & 0x7) as u32;
                    let rd = (hw & 0x7) as u32;
                    let op2 = if imm_op {
                        (hw >> 6 & 0x7) as u32
                    } else {
                        self.regs[(hw >> 6 & 0x7) as usize]
                    };
                    let a = self.regs[rn as usize];
                    let result = if sub {
                        self.add_with_carry(a, !op2, true, true)
                    } else {
                        self.add_with_carry(a, op2, false, true)
                    };
                    self.regs[rd as usize] = result;
                    return Ok(next);
                }
                // shift imm
                let shift_type = (hw >> 11 & 0x3) as u32;
                let amount = (hw >> 6 & 0x1F) as u32;
                let rm = (hw >> 3 & 0x7) as u32;
                let rd = (hw & 0x7) as u32;
                let (value, carry) =
                    self.shift(self.regs[rm as usize], shift_type, amount, false);
                self.regs[rd as usize] = value;
                self.set_nz(value);
                self.set_c(carry);
                Ok(next)
            }
            0b001 => {
                let opcode = hw >> 11 & 0x3;
                let rd = (hw >> 8 & 0x7) as u32;
                let imm = (hw & 0xFF) as u32;
                match opcode {
                    0 => {
                        self.regs[rd as usize] = imm;
                        self.set_nz(imm);
                    }
                    1 => {
                        self.add_with_carry(self.regs[rd as usize], !imm, true, true);
                    }
                    2 => {
                        let r = self.add_with_carry(self.regs[rd as usize], imm, false, true);
                        self.regs[rd as usize] = r;
                    }
                    _ => {
                        let r = self.add_with_carry(self.regs[rd as usize], !imm, true, true);
                        self.regs[rd as usize] = r;
                    }
                }
                Ok(next)
            }
            0b010 => {
                if hw >> 10 & 0x7 == 0b000 {
                    // data processing reg
                    let opcode = hw >> 6 & 0xF;
                    let rm = (hw >> 3 & 0x7) as u32;
                    let rd = (hw & 0x7) as u32;
                    let a = self.regs[rd as usize];
                    let b = self.regs[rm as usize];
                    let c = self.flag_c();
                    let result = match opcode {
                        0x0 => {
                            let r = a & b;
                            self.set_nz(r);
                            r
                        }
                        0x1 => {
                            let r = a ^ b;
                            self.set_nz(r);
                            r
                        }
                        0x2 => {
                            let (r, carry) = self.shift(a, 0, b & 0xFF, true);
                            self.set_nz(r);
                            if b & 0xFF != 0 {
                                self.set_c(carry);
                            }
                            r
                        }
                        0x3 => {
                            let (r, carry) = self.shift(a, 1, b & 0xFF, true);
                            self.set_nz(r);
                            if b & 0xFF != 0 {
                                self.set_c(carry);
                            }
                            r
                        }
                        0x4 => {
                            let (r, carry) = self.shift(a, 2, b & 0xFF, true);
                            self.set_nz(r);
                            if b & 0xFF != 0 {
                                self.set_c(carry);
                            }
                            r
                        }
                        0x5 => self.add_with_carry(a, b, c, true),
                        0x6 => self.add_with_carry(a, !b, c, true),
                        0x7 => {
                            let (r, carry) = self.shift(a, 3, b & 0xFF, true);
                            self.set_nz(r);
                            if b & 0xFF != 0 {
                                self.set_c(carry);
                            }
                            r
                        }
                        0x8 => {
                            let r = a & b;
                            self.set_nz(r);
                            return Ok(next);
                        }
                        0x9 => {
                            let r = 0u32.wrapping_sub(b);
                            self.add_with_carry(0, !b, true, true);
                            r
                        }
                        0xA => {
                            self.add_with_carry(a, !b, true, true);
                            return Ok(next);
                        }
                        0xB => {
                            self.add_with_carry(a, b, false, true);
                            return Ok(next);
                        }
                        0xC => {
                            let r = a | b;
                            self.set_nz(r);
                            r
                        }
                        0xD => {
                            let r = a.wrapping_mul(b);
                            self.set_nz(r);
                            r
                        }
                        0xE => {
                            let r = a & !b;
                            self.set_nz(r);
                            r
                        }
                        _ => {
                            let r = !b;
                            self.set_nz(r);
                            r
                        }
                    };
                    self.regs[rd as usize] = result;
                    return Ok(next);
                }
                if hw >> 10 & 0x7 == 0b001 {
                    // hi reg ops / bx
                    let opcode = hw >> 8 & 0x3;
                    let h1 = hw >> 7 & 1;
                    let h2 = hw >> 6 & 1;
                    let rd = ((hw & 0x7) | (h1 << 3)) as u32;
                    let rm = ((hw >> 3 & 0x7) | (h2 << 3)) as u32;
                    match opcode {
                        0 => {
                            let r = self.reg(rd, pc).wrapping_add(self.reg(rm, pc));
                            if rd == 15 {
                                self.thumb = r & 1 != 0;
                                return Ok(r);
                            }
                            self.regs[rd as usize] = r;
                        }
                        1 => {
                            self.add_with_carry(self.reg(rd, pc), !self.reg(rm, pc), true, true);
                        }
                        2 => {
                            let r = self.reg(rm, pc);
                            if rd == 15 {
                                self.thumb = r & 1 != 0;
                                return Ok(r);
                            }
                            self.regs[rd as usize] = r;
                        }
                        _ => {
                            // BX / BLX
                            let target = self.reg(rm, pc);
                            if h1 != 0 {
                                self.regs[14] = next | 1;
                            }
                            self.thumb = target & 1 != 0;
                            return Ok(target);
                        }
                    }
                    return Ok(next);
                }
                if hw >> 11 & 0x3 == 0b01 {
                    // LDR literal
                    let rd = (hw >> 8 & 0x7) as u32;
                    let addr = ((pc.wrapping_add(4)) & !3)
                        .wrapping_add(((hw & 0xFF) as u32) << 2);
                    let v = self.read_mem(addr, 4)?;
                    self.regs[rd as usize] = v;
                    return Ok(next);
                }
                // load/store reg offset
                let opcode = hw >> 9 & 0x7;
                let rm = (hw >> 6 & 0x7) as u32;
                let rn = (hw >> 3 & 0x7) as u32;
                let rd = (hw & 0x7) as u32;
                let addr = self.regs[rn as usize].wrapping_add(self.regs[rm as usize]);
                match opcode {
                    0 => {
                        let v = self.regs[rd as usize];
                        self.write_mem(addr & !3, 4, v)?;
                    }
                    1 => {
                        let v = self.regs[rd as usize];
                        self.write_mem(addr & !1, 2, v)?;
                    }
                    2 => {
                        let v = self.regs[rd as usize];
                        self.write_mem(addr, 1, v)?;
                    }
                    3 => {
                        let v = self.read_mem(addr, 1)? as u8 as i8 as i32 as u32;
                        self.regs[rd as usize] = v;
                    }
                    4 => {
                        let aligned = addr & !3;
                        let v = self.read_mem(aligned, 4)?;
                        self.regs[rd as usize] = v.rotate_right(8 * (addr & 3));
                    }
                    5 => {
                        let v = self.read_mem(addr & !1, 2)?;
                        self.regs[rd as usize] = v;
                    }
                    6 => {
                        let v = self.read_mem(addr, 1)?;
                        self.regs[rd as usize] = v;
                    }
                    _ => {
                        let v = self.read_mem(addr & !1, 2)? as u16 as i16 as i32 as u32;
                        self.regs[rd as usize] = v;
                    }
                }
                Ok(next)
            }
            0b011 => {
                // load/store imm offset
                let byte = hw >> 12 & 1 != 0;
                let load = hw >> 11 & 1 != 0;
                let imm = (hw >> 6 & 0x1F) as u32;
                let rn = (hw >> 3 & 0x7) as u32;
                let rd = (hw & 0x7) as u32;
                let offset = if byte { imm } else { imm << 2 };
                let addr = self.regs[rn as usize].wrapping_add(offset);
                if load {
                    let v = if byte {
                        self.read_mem(addr, 1)?
                    } else {
                        let aligned = addr & !3;
                        let v = self.read_mem(aligned, 4)?;
                        v.rotate_right(8 * (addr & 3))
                    };
                    self.regs[rd as usize] = v;
                } else {
                    let v = self.regs[rd as usize];
                    if byte {
                        self.write_mem(addr, 1, v)?;
                    } else {
                        self.write_mem(addr & !3, 4, v)?;
                    }
                }
                Ok(next)
            }
            0b100 => {
                if hw >> 12 & 1 == 0 {
                    // load/store halfword imm
                    let load = hw >> 11 & 1 != 0;
                    let imm = ((hw >> 6 & 0x1F) as u32) << 1;
                    let rn = (hw >> 3 & 0x7) as u32;
                    let rd = (hw & 0x7) as u32;
                    let addr = self.regs[rn as usize].wrapping_add(imm);
                    if load {
                        let v = self.read_mem(addr & !1, 2)?;
                        self.regs[rd as usize] = v;
                    } else {
                        let v = self.regs[rd as usize];
                        self.write_mem(addr & !1, 2, v)?;
                    }
                    return Ok(next);
                }
                // SP-relative load/store
                let load = hw >> 11 & 1 != 0;
                let rd = (hw >> 8 & 0x7) as u32;
                let addr = self.regs[13].wrapping_add(((hw & 0xFF) as u32) << 2);
                if load {
                    let v = self.read_mem(addr & !3, 4)?;
                    self.regs[rd as usize] = v;
                } else {
                    let v = self.regs[rd as usize];
                    self.write_mem(addr & !3, 4, v)?;
                }
                Ok(next)
            }
            0b101 => {
                if hw >> 12 & 1 == 0 {
                    // ADR / ADD SP imm
                    let rd = (hw >> 8 & 0x7) as u32;
                    let imm = ((hw & 0xFF) as u32) << 2;
                    let base = if hw >> 11 & 1 != 0 {
                        self.regs[13]
                    } else {
                        pc.wrapping_add(4) & !3
                    };
                    self.regs[rd as usize] = base.wrapping_add(imm);
                    return Ok(next);
                }
                if hw >> 10 & 0x3 == 0b00 {
                    // ADD/SUB SP imm7
                    let imm = ((hw & 0x7F) as u32) << 2;
                    if hw >> 7 & 1 != 0 {
                        self.regs[13] = self.regs[13].wrapping_sub(imm);
                    } else {
                        self.regs[13] = self.regs[13].wrapping_add(imm);
                    }
                    return Ok(next);
                }
                if hw >> 10 & 0x3 == 0b01 || hw >> 10 & 0x3 == 0b11 {
                    // PUSH / POP
                    let load = hw >> 11 & 1 != 0;
                    let r_bit = hw >> 8 & 1 != 0;
                    let mut list: Vec<u32> = (0..8u32)
                        .filter(|r| hw & (1 << r) != 0)
                        .collect();
                    if r_bit {
                        list.push(if load { 15 } else { 14 });
                    }
                    let count = list.len() as u32;
                    if load {
                        let mut addr = self.regs[13];
                        let mut jump = None;
                        for r in &list {
                            let v = self.read_mem(addr & !3, 4)?;
                            if *r == 15 {
                                jump = Some(v);
                            } else {
                                self.regs[*r as usize] = v;
                            }
                            addr = addr.wrapping_add(4);
                        }
                        self.regs[13] = self.regs[13].wrapping_add(4 * count);
                        if let Some(target) = jump {
                            self.thumb = target & 1 != 0;
                            return Ok(target);
                        }
                    } else {
                        let base = self.regs[13].wrapping_sub(4 * count);
                        let mut addr = base;
                        for r in &list {
                            let v = self.regs[*r as usize];
                            self.write_mem(addr & !3, 4, v)?;
                            addr = addr.wrapping_add(4);
                        }
                        self.regs[13] = base;
                    }
                    return Ok(next);
                }
                if hw >> 10 & 0x3 == 0b10 && hw >> 8 & 0x3 == 0b10 {
                    // BKPT
                    return Err(Fault::Swi(0));
                }
                // CBZ/CBNZ are ARMv6T2; undefined on v5
                Err(Fault::Undefined)
            }
            0b110 => {
                if hw >> 12 & 1 == 0 {
                    // LDMIA/STMIA
                    let load = hw >> 11 & 1 != 0;
                    let rn = (hw >> 8 & 0x7) as u32;
                    let list: Vec<u32> =
                        (0..8u32).filter(|r| hw & (1 << r) != 0).collect();
                    if list.is_empty() {
                        return Ok(next);
                    }
                    let base = self.regs[rn as usize];
                    let mut addr = base;
                    for r in &list {
                        if load {
                            let v = self.read_mem(addr & !3, 4)?;
                            self.regs[*r as usize] = v;
                        } else {
                            let v = self.regs[*r as usize];
                            self.write_mem(addr & !3, 4, v)?;
                        }
                        addr = addr.wrapping_add(4);
                    }
                    if !(load && list.contains(&rn)) {
                        self.regs[rn as usize] =
                            base.wrapping_add(4 * list.len() as u32);
                    }
                    return Ok(next);
                }
                // conditional branch / SWI
                let cond = (hw >> 8 & 0xF) as u32;
                if cond == 0xF {
                    return Err(Fault::Swi((hw & 0xFF) as u32));
                }
                if cond == 0xE {
                    return Err(Fault::Undefined);
                }
                if cond_passes(cond, self.cpsr) {
                    let imm = (((hw & 0xFF) as i32) << 24 >> 23) as u32;
                    return Ok(pc.wrapping_add(4).wrapping_add(imm));
                }
                Ok(next)
            }
            _ => {
                // 0b111: B / BL prefix/suffix
                if hw >> 11 & 0x3 == 0b00 {
                    let imm = (((hw & 0x7FF) as i32) << 21 >> 20) as u32;
                    return Ok(pc.wrapping_add(4).wrapping_add(imm));
                }
                if hw >> 11 & 0x3 == 0b10 {
                    // BL prefix: LR = pc+4 + (imm11 << 12)
                    let imm = (((hw & 0x7FF) as i32) << 21 >> 9) as u32;
                    self.regs[14] = pc.wrapping_add(4).wrapping_add(imm);
                    return Ok(next);
                }
                if hw >> 11 & 0x3 == 0b11 {
                    // BL suffix
                    let imm = ((hw & 0x7FF) as u32) << 1;
                    let target = self.regs[14].wrapping_add(imm);
                    self.regs[14] = next | 1;
                    self.thumb = true;
                    return Ok(target | 1);
                }
                if hw >> 11 & 0x3 == 0b01 {
                    // BLX suffix
                    let imm = ((hw & 0x7FF) as u32) << 1;
                    let target = (self.regs[14].wrapping_add(imm)) & !3;
                    self.regs[14] = next | 1;
                    self.thumb = false;
                    return Ok(target);
                }
                Err(Fault::Undefined)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Capstone-equivalent register access (r0-r3 relevant subset)
// ---------------------------------------------------------------------------

/// (reads, writes, is_spill) for an ARM word, mirroring capstone
/// `regs_access()` plus the spill rule. None = capstone fails to
/// decode (instruction skipped by executed_rbw).
fn regs_access(word: u32) -> Option<(Vec<u32>, Vec<u32>, bool)> {
    let cond = word >> 28;
    if cond == 0xF {
        if word >> 25 & 0x7 == 0b101 {
            return Some((vec![15], vec![14], false)); // BLX imm
        }
        return None;
    }
    let op1 = word >> 25 & 0x7;
    match op1 {
        0b000 | 0b001 => {
            if word & 0x0FFF_FFF0 == 0x012F_FF10 {
                return Some((vec![word & 0xF], vec![], false)); // BX
            }
            if word & 0x0FFF_FFF0 == 0x012F_FF30 {
                return Some((vec![word & 0xF], vec![14], false)); // BLX
            }
            if word & 0x0FF0_00F0 == 0x0120_0070 {
                return Some((vec![], vec![], false)); // BKPT
            }
            if word & 0x0FBF_0FFF == 0x010F_0000 {
                return Some((vec![], vec![word >> 12 & 0xF], false)); // MRS
            }
            if word & 0x0FBF_0FFF == 0x012F_0000 {
                return Some((vec![word & 0xF], vec![], false)); // MSR reg
            }
            if word & 0x0DBF_F000 == 0x0320_F000 || word & 0x0DBF_F000 == 0x0360_F000 {
                return Some((vec![], vec![], false)); // MSR imm
            }
            if word & 0x0FFF_0FF0 == 0x016F_0F10 {
                return Some((vec![word & 0xF], vec![word >> 12 & 0xF], false)); // CLZ
            }
            if op1 == 0 && word & 0x90 == 0x90 {
                return regs_access_mul_extra(word);
            }
            // Data processing
            let imm_op = word >> 25 & 1 != 0;
            let opcode = word >> 21 & 0xF;
            let rn = word >> 16 & 0xF;
            let rd = word >> 12 & 0xF;
            let mut reads = Vec::new();
            if !matches!(opcode, 0xD | 0xF) {
                reads.push(rn);
            }
            if !imm_op {
                if word & 0x10 != 0 {
                    if word & 0x80 != 0 {
                        return None;
                    }
                    reads.push(word >> 8 & 0xF); // rs
                }
                reads.push(word & 0xF); // rm
            }
            let writes = if matches!(opcode, 0x8 | 0x9 | 0xA | 0xB) {
                Vec::new()
            } else {
                vec![rd]
            };
            Some((reads, writes, false))
        }
        0b010 | 0b011 => {
            if op1 == 0b011 && word & 0x10 != 0 {
                return None;
            }
            let reg_off = word >> 25 & 1 != 0;
            let pre = word >> 24 & 1 != 0;
            let byte = word >> 22 & 1 != 0;
            let writeback = word >> 21 & 1 != 0;
            let load = word >> 20 & 1 != 0;
            let rn = word >> 16 & 0xF;
            let rd = word >> 12 & 0xF;
            let mut reads = vec![rn];
            if reg_off {
                reads.push(word & 0xF);
            }
            let mut writes = Vec::new();
            if load {
                writes.push(rd);
            } else {
                reads.push(rd);
            }
            if !pre || writeback {
                writes.push(rn);
            }
            let is_spill = !load && !byte && rn == 13;
            Some((reads, writes, is_spill))
        }
        0b100 => {
            let writeback = word >> 21 & 1 != 0;
            let load = word >> 20 & 1 != 0;
            let rn = word >> 16 & 0xF;
            let reglist = word & 0xFFFF;
            let list: Vec<u32> = (0..16u32).filter(|r| reglist & (1 << r) != 0).collect();
            if load {
                let mut writes = list;
                if writeback {
                    writes.push(rn);
                }
                Some((vec![rn], writes, false))
            } else {
                let mut reads = vec![rn];
                reads.extend(list);
                let writes = if writeback { vec![rn] } else { Vec::new() };
                Some((reads, writes, true))
            }
        }
        0b101 => {
            let link = word >> 24 & 1 != 0;
            Some((
                vec![15],
                if link { vec![14] } else { Vec::new() },
                false,
            ))
        }
        0b110 => {
            // LDC/STC: rn read (+writeback), coproc regs not r0-r3
            let pre = word >> 24 & 1 != 0;
            let writeback = word >> 21 & 1 != 0;
            let rn = word >> 16 & 0xF;
            let writes = if !pre || writeback {
                vec![rn]
            } else {
                Vec::new()
            };
            Some((vec![rn], writes, false))
        }
        _ => {
            if word >> 24 & 0xF == 0xF {
                return Some((vec![], vec![], false)); // SWI
            }
            if word & 0x10 != 0 {
                let rd = word >> 12 & 0xF;
                if word >> 20 & 1 != 0 {
                    Some((vec![], vec![rd], false)) // MRC
                } else {
                    Some((vec![rd], vec![], false)) // MCR
                }
            } else {
                Some((vec![], vec![], false)) // CDP
            }
        }
    }
}

fn regs_access_mul_extra(word: u32) -> Option<(Vec<u32>, Vec<u32>, bool)> {
    let op = word >> 23 & 0x3;
    let kind = word >> 5 & 0x3;
    if op == 0 && kind == 0 {
        // MUL/MLA
        let accumulate = word >> 21 & 1 != 0;
        let rd = word >> 16 & 0xF;
        let rn = word >> 12 & 0xF;
        let rs = word >> 8 & 0xF;
        let rm = word & 0xF;
        let mut reads = vec![rm, rs];
        if accumulate {
            reads.push(rn);
        }
        return Some((reads, vec![rd], false));
    }
    if op == 1 && kind == 0 {
        // long multiply
        let accumulate = word >> 21 & 1 != 0;
        let rd_hi = word >> 16 & 0xF;
        let rd_lo = word >> 12 & 0xF;
        let rs = word >> 8 & 0xF;
        let rm = word & 0xF;
        let mut reads = vec![rm, rs];
        if accumulate {
            reads.push(rd_lo);
            reads.push(rd_hi);
        }
        return Some((reads, vec![rd_lo, rd_hi], false));
    }
    if word & 0x0FB0_0FF0 == 0x0100_0090 {
        // SWP
        let rn = word >> 16 & 0xF;
        let rd = word >> 12 & 0xF;
        let rm = word & 0xF;
        return Some((vec![rn, rm], vec![rd], false));
    }
    if kind == 0 {
        // DSP multiply variants (SMLAxy etc.): rd, rm, rs, rn
        let rd = word >> 16 & 0xF;
        let rn = word >> 12 & 0xF;
        let rs = word >> 8 & 0xF;
        let rm = word & 0xF;
        return Some((vec![rm, rs, rn], vec![rd], false));
    }
    // Extra load/store
    let pre = word >> 24 & 1 != 0;
    let imm_off = word >> 22 & 1 != 0;
    let writeback = word >> 21 & 1 != 0;
    let load = word >> 20 & 1 != 0;
    let rn = word >> 16 & 0xF;
    let rd = word >> 12 & 0xF;
    let mut reads = vec![rn];
    if !imm_off {
        reads.push(word & 0xF);
    }
    let mut writes = Vec::new();
    match (load, kind) {
        (false, 1) => reads.push(rd),       // STRH
        (true, 1) => writes.push(rd),       // LDRH
        (false, 2) => {
            // LDRD
            writes.push(rd);
            writes.push(rd + 1);
        }
        (false, 3) => {
            // STRD
            reads.push(rd);
            reads.push(rd + 1);
        }
        (true, 2) | (true, 3) => writes.push(rd), // LDRSB/LDRSH
        _ => return None,
    }
    if !pre || writeback {
        writes.push(rn);
    }
    Some((reads, writes, false))
}

fn executed_rbw(
    trace: &[(u32, u32, bool)],
    pe: &crate::pe::PEFile,
    data: &[u8],
    start_va: u32,
    end_va: u32,
    kill_after: &HashSet<usize>,
) -> BTreeSet<i64> {
    let mut written: HashSet<u32> = HashSet::new();
    let mut rbw: BTreeSet<i64> = BTreeSet::new();
    let mut was_outside = false;
    for (idx, (addr, _size, cond_ok)) in trace.iter().enumerate() {
        let in_entry = start_va <= *addr && *addr < end_va;
        if in_entry && was_outside {
            written.extend(0..4);
        }
        if kill_after.contains(&idx) {
            written.extend(0..4);
        }
        was_outside = !in_entry;
        if !cond_ok {
            continue;
        }
        if *addr < pe.image_base {
            continue;
        }
        let rva = addr - pe.image_base;
        let code = match pe.read_at_rva(data, rva, 4) {
            Ok(c) if c.len() == 4 => c,
            _ => continue,
        };
        let word = u32::from_le_bytes(code.try_into().unwrap());
        let (reads, writes, is_spill) = match regs_access(word) {
            Some(v) => v,
            None => continue,
        };
        for r in reads {
            if r < 4 && !is_spill && !written.contains(&r) {
                rbw.insert(r as i64);
            }
        }
        for r in writes {
            if r < 4 {
                written.insert(r);
            }
        }
    }
    rbw
}

// ---------------------------------------------------------------------------
// run_once
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum StubR0 {
    Single(u32),
    Seq(Vec<u32>),
}

struct StubInfo {
    trace_index: usize,
}

struct RunResult {
    exit_reason: String,
    exit_pc: Option<String>,
    intno: Option<i64>,
    error: Option<String>,
    insns: u64,
    trace: Vec<(u32, u32, bool)>,
    stubbed: Vec<StubInfo>,
    stack_rbw: Vec<i64>,
    seconds: f64,
    demand_mapped: usize,
    hot_pcs: Vec<(String, i64)>,
    invalid_last: Option<(i64, String)>,
    tail_pcs: Vec<String>,
}

impl RunResult {
    fn exit_json(&self) -> Json {
        let mut fields = vec![
            ("reason".to_string(), Json::str(&self.exit_reason)),
            (
                "exit_pc".to_string(),
                self.exit_pc
                    .as_ref()
                    .map(|s| Json::str(s))
                    .unwrap_or(Json::Null),
            ),
        ];
        if let Some(n) = self.intno {
            fields.push(("intno".to_string(), Json::int(n)));
        }
        Json::Obj(fields)
    }
}

fn hex(v: u32) -> String {
    format!("{v:#x}")
}

fn run_once(
    template: &MachineTemplate,
    start_va: u32,
    regs: [u32; 4],
    stub_r0: &StubR0,
    stack_vals: &[u32],
) -> RunResult {
    let t0 = Instant::now();
    let ranges = &template.ranges;
    let noncode = &template.noncode;
    let mut cpu = Cpu {
        regs: [0; 16],
        cpsr: 0x4000_01D3,
        thumb: false,
        mem: template.mem.clone(),
        write_journal: Vec::new(),
        stack_read: BTreeSet::new(),
        stack_written: BTreeSet::new(),
    };
    if !stack_vals.is_empty() {
        cpu.mem.write_bytes(ENTRY_SP, &pack_u32s(stack_vals));
    }
    cpu.regs[13] = ENTRY_SP;
    cpu.regs[14] = RET_ADDR;
    for (i, v) in regs.iter().enumerate() {
        cpu.regs[i] = *v;
    }
    let mut trace: Vec<(u32, u32, bool)> = Vec::new();
    let mut stubbed: Vec<StubInfo> = Vec::new();
    let mut invalid: Vec<(i64, u32)> = Vec::new();
    let mut demand_mapped: Vec<u32> = Vec::new();
    let mut pc_state: HashMap<u32, ([u32; 16], usize)> = HashMap::new();
    let mut prev_pc: u32 = start_va;
    let mut n_insn: u64 = 0;
    let mut exit_reason = "returned".to_string();
    let mut exit_pc: Option<String> = None;
    let mut intno: Option<i64> = None;
    let mut err: Option<String> = None;
    let mut begin: u32 = start_va;

    for _attempt in 0..(MAX_STUB_CALLS + MAX_DEMAND_PAGES + 1) {
        exit_reason = "returned".to_string();
        exit_pc = None;
        let n_invalid_before = invalid.len();
        // --- execute until stop condition ---
        let mut pc = begin;
        // Unicorn emu_start(begin) sets the T bit from begin's
        // low bit: a stub resume to an even LR after a BX to an
        // odd (seeded) pointer returns to ARM state.
        cpu.thumb = pc & 1 != 0;
        pc &= !1;
        loop {
            if !cpu.mem.is_mapped(pc) {
                // fetch unmapped: hook_code never fires
                invalid.push((21, pc));
                err = Some(
                    "UcError('Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)')".to_string(),
                );
                exit_reason = "error".to_string();
                break;
            }
            if pc == RET_ADDR {
                // emu_start(until=RET_ADDR) stops before the
                // code hook fires there.
                exit_reason = "returned".to_string();
                break;
            }
            n_insn += 1;
            if n_insn > MAX_INSNS {
                exit_reason = "max-insns".to_string();
                break;
            }
            if !in_ranges(pc, ranges) {
                exit_reason = "unmapped-target".to_string();
                exit_pc = Some(hex(pc));
                break;
            }
            let size: u32 = if cpu.thumb { 2 } else { 4 };
            let cond_ok = if cpu.mem.is_mapped(pc.wrapping_add(3)) {
                let word = cpu.mem.read_u32_raw(pc);
                cond_passes(word >> 28, cpu.cpsr)
            } else {
                true
            };
            trace.push((pc, size, cond_ok));
            if pc < prev_pc {
                // cycle check
                let mut regs_now = [0u32; 16];
                regs_now[..13].copy_from_slice(&cpu.regs[..13]);
                regs_now[13] = cpu.regs[13];
                regs_now[14] = cpu.regs[14];
                regs_now[15] = cpu.cpsr;
                let mut cycle = false;
                if let Some((regs0, j0)) = pc_state.get(&pc) {
                    if *regs0 == regs_now {
                        let mut first_old: HashMap<(u32, u32), u32> = HashMap::new();
                        for (a, s, old) in &cpu.write_journal[*j0..] {
                            first_old.entry((*a, *s)).or_insert(*old);
                        }
                        cycle = true;
                        for ((a, s), old) in &first_old {
                            if !cpu.mem.is_mapped(*a) {
                                cycle = false;
                                break;
                            }
                            let mut buf = [0u8; 4];
                            cpu.mem.read_bytes(*a, &mut buf[..*s as usize]);
                            if u32::from_le_bytes(buf) != *old {
                                cycle = false;
                                break;
                            }
                        }
                    }
                }
                if cycle {
                    exit_reason = "cycle".to_string();
                    exit_pc = Some(hex(pc));
                    break;
                }
                pc_state.insert(pc, (regs_now, cpu.write_journal.len()));
            }
            prev_pc = pc;
            let result = if cpu.thumb {
                let mut b = [0u8; 2];
                cpu.mem.read_bytes(pc, &mut b);
                cpu.exec_thumb(pc, u16::from_le_bytes(b))
            } else {
                let word = cpu.mem.read_u32_raw(pc);
                cpu.exec_arm(pc, word)
            };
            match result {
                Ok(next) => {
                    pc = next;
                    if pc & 1 != 0 {
                        cpu.thumb = true;
                        pc &= !1;
                    }
                }
                Err(Fault::ReadUnmapped(addr)) => {
                    invalid.push((19, addr));
                    err = Some(
                        "UcError('Invalid memory read (UC_ERR_READ_UNMAPPED)')".to_string(),
                    );
                    exit_reason = "error".to_string();
                    break;
                }
                Err(Fault::WriteUnmapped(addr)) => {
                    invalid.push((20, addr));
                    err = Some(
                        "UcError('Invalid memory write (UC_ERR_WRITE_UNMAPPED)')".to_string(),
                    );
                    exit_reason = "error".to_string();
                    break;
                }
                Err(Fault::FetchUnmapped(addr)) => {
                    invalid.push((21, addr));
                    err = Some(
                        "UcError('Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)')".to_string(),
                    );
                    exit_reason = "error".to_string();
                    break;
                }
                Err(Fault::Swi(n)) => {
                    exit_reason = "trap-swi".to_string();
                    exit_pc = Some(hex(pc));
                    intno = Some(n as i64);
                    break;
                }
                Err(Fault::Undefined) => {
                    err = Some(
                        "UcError('Unhandled CPU exception (UC_ERR_EXCEPTION)')".to_string(),
                    );
                    exit_reason = "error".to_string();
                    break;
                }
            }
        }
        // --- retry logic (stub / demand map) ---
        let mut do_stub = |cpu: &mut Cpu,
                           trace: &Vec<(u32, u32, bool)>,
                           stubbed: &mut Vec<StubInfo>|
         -> Option<u32> {
            if stubbed.len() >= MAX_STUB_CALLS {
                return None;
            }
            let jmp_pc = trace.last()?.0;
            if !cpu.mem.is_mapped(jmp_pc) || !cpu.mem.is_mapped(jmp_pc.wrapping_add(3)) {
                return None;
            }
            let word = cpu.mem.read_u32_raw(jmp_pc);
            let is_call = word >> 24 & 0xF == 11 || word >> 24 == 250;
            let resume_pc = if is_call {
                jmp_pc.wrapping_add(4)
            } else {
                cpu.regs[14]
            };
            stubbed.push(StubInfo {
                trace_index: trace.len(),
            });
            let value = match stub_r0 {
                StubR0::Single(v) => *v,
                StubR0::Seq(vals) => vals[(stubbed.len() - 1) % vals.len()],
            };
            cpu.regs[0] = value;
            if resume_pc == 0 {
                None
            } else {
                Some(resume_pc)
            }
        };
        if err.is_some() {
            if exit_reason != "error" {
                break;
            }
            let fresh = &invalid[n_invalid_before..];
            if fresh.is_empty() {
                break;
            }
            let (last_access, last_addr) = *fresh.last().unwrap();
            if last_access == 19 || last_access == 20 {
                if demand_mapped.len() >= MAX_DEMAND_PAGES || trace.is_empty() {
                    break;
                }
                let page = last_addr & !4095;
                if demand_mapped.contains(&page) {
                    break;
                }
                if !cpu.mem.map(page, 4096) {
                    break;
                }
                demand_mapped.push(page);
                begin = trace.last().unwrap().0;
                err = None;
                continue;
            }
            if last_access != 21 {
                break;
            }
            match do_stub(&mut cpu, &trace, &mut stubbed) {
                Some(resume) => {
                    begin = resume;
                    err = None;
                    continue;
                }
                None => break,
            }
        }
        if exit_reason == "unmapped-target" {
            let tpc = u32::from_str_radix(
                exit_pc.as_deref().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if noncode
                .iter()
                .any(|(lo, hi)| *lo <= tpc && (tpc as u64) < *hi)
            {
                if let Some(resume) = do_stub(&mut cpu, &trace, &mut stubbed) {
                    begin = resume;
                    err = None;
                    continue;
                }
            }
        }
        break;
    }

    // hot pcs: Counter.most_common(5), ties by first encounter
    let mut counts: Vec<(u32, i64)> = Vec::new();
    for (addr, _, _) in &trace {
        match counts.iter_mut().find(|(a, _)| a == addr) {
            Some((_, c)) => *c += 1,
            None => counts.push((*addr, 1)),
        }
    }
    let mut indexed: Vec<(usize, u32, i64)> = counts
        .into_iter()
        .enumerate()
        .map(|(i, (a, c))| (i, a, c))
        .collect();
    indexed.sort_by(|x, y| y.2.cmp(&x.2).then(x.0.cmp(&y.0)));
    let hot_pcs: Vec<(String, i64)> = indexed
        .into_iter()
        .take(5)
        .map(|(_, a, c)| (hex(a), c))
        .collect();
    RunResult {
        exit_reason,
        exit_pc,
        intno,
        error: err,
        insns: n_insn,
        tail_pcs: trace
            .iter()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|t| hex(t.0))
            .collect(),
        trace,
        stubbed,
        stack_rbw: cpu.stack_read.into_iter().collect(),
        seconds: (t0.elapsed().as_secs_f64() * 10000.0).round() / 10000.0,
        demand_mapped: demand_mapped.len(),
        hot_pcs,
        invalid_last: invalid.last().map(|(a, addr)| (*a, hex(*addr))),
    }
}

// ---------------------------------------------------------------------------
// observe_function
// ---------------------------------------------------------------------------

fn ints_json(vals: &[i64]) -> Json {
    Json::Arr(vals.iter().map(|v| Json::int(*v)).collect())
}

fn set_json(vals: &BTreeSet<i64>) -> Json {
    Json::Arr(vals.iter().map(|v| Json::int(*v)).collect())
}

fn round4(v: f64) -> f64 {
    (v * 10000.0).round() / 10000.0
}

pub fn float_json(v: f64) -> Json {
    // Python repr of round(x, 4): shortest, always a decimal point
    let s = format!("{v:.4}");
    let s = s.trim_end_matches('0');
    let s = if s.ends_with('.') {
        format!("{s}0")
    } else {
        s.to_string()
    };
    Json::Num(s)
}

struct ObserveCtx<'a> {
    pe: &'a crate::pe::PEFile,
    data: &'a [u8],
    start_va: u32,
    end_va: u32,
    need_stack: bool,
    filed: Option<i64>,
    placeholder: bool,
    sealed_zero: bool,
}

impl ObserveCtx<'_> {
    fn exact(&self, rbw: &BTreeSet<i64>, stack: &[i64]) -> bool {
        if self.placeholder {
            if rbw.is_empty() && stack.is_empty() {
                return self.sealed_zero;
            }
            let mut k: i64 = if rbw.is_empty() {
                0
            } else {
                rbw.iter().max().unwrap() + 1
            };
            if !stack.is_empty() {
                k = k.max(4 + stack.iter().max().unwrap() + 1);
            }
            let want_rbw: Vec<i64> = (0..k.min(4)).collect();
            let want_stack: Vec<i64> = if k > 4 {
                (0..k - 4).collect()
            } else {
                Vec::new()
            };
            return k >= 1
                && rbw.iter().copied().collect::<Vec<_>>() == want_rbw
                && stack == want_stack.as_slice();
        }
        let filed = match self.filed {
            None => return true,
            Some(f) => f,
        };
        if filed >= 5 {
            rbw.iter().copied().collect::<Vec<_>>() == vec![0, 1, 2, 3]
                && stack == (0..filed - 4).collect::<Vec<_>>().as_slice()
        } else {
            rbw.iter().copied().collect::<Vec<_>>() == (0..filed).collect::<Vec<_>>()
        }
    }
    fn beyond(&self, rbw: &BTreeSet<i64>, stack: &[i64]) -> bool {
        if self.placeholder || self.filed.is_none() {
            return false;
        }
        let filed = self.filed.unwrap();
        if rbw.iter().any(|r| *r >= filed.min(4)) {
            return true;
        }
        self.need_stack
            && !stack.is_empty()
            && *stack.iter().max().unwrap() >= (filed - 4).max(0)
    }
}

#[allow(clippy::too_many_arguments)]
fn observe_function(
    machine_fn: &mut dyn FnMut(&str) -> Rc<MachineTemplate>,
    pe: &crate::pe::PEFile,
    data: &[u8],
    start_va: u32,
    end_va: u32,
    need_stack: bool,
    filed: Option<i64>,
    placeholder: bool,
    sealed_zero: bool,
    arg_types: Option<&[String]>,
) -> Json {
    let ctx = ObserveCtx {
        pe,
        data,
        start_va,
        end_va,
        need_stack,
        filed,
        placeholder,
        sealed_zero,
    };
    let regs_a: [u32; 4] = [0, 1, 2, 3].map(|i| SCRATCH_BASE + i * 256);
    let regs_b: [u32; 4] = [0, 1, 2, 3].map(|i| SCRATCH_BASE + 2048 + i * 256);
    let stack_a: Vec<u32> = (0..16).map(|i| SCRATCH_BASE + 4096 + i * 256).collect();
    let stack_b: Vec<u32> = (0..16).map(|i| SCRATCH_BASE + 8192 + i * 256).collect();
    let run_a = run_once(
        &machine_fn("self"),
        start_va,
        regs_a,
        &StubR0::Single(SCRATCH_BASE + 3840),
        &stack_a,
    );
    let run_b = run_once(
        &machine_fn("self"),
        start_va,
        regs_b,
        &StubR0::Single(0),
        &stack_b,
    );
    let rbw_of = |run: &RunResult| -> BTreeSet<i64> {
        let kill: HashSet<usize> = run.stubbed.iter().map(|s| s.trace_index).collect();
        executed_rbw(&run.trace, pe, data, start_va, end_va, &kill)
    };
    let rbw_a = rbw_of(&run_a);
    let rbw_b = rbw_of(&run_b);
    let stack_rbw_a = run_a.stack_rbw.clone();
    let stack_rbw_b = run_b.stack_rbw.clone();
    let hot_json = |run: &RunResult| -> Json {
        Json::Arr(
            run.hot_pcs
                .iter()
                .map(|(a, c)| Json::Arr(vec![Json::str(a), Json::int(*c)]))
                .collect(),
        )
    };
    let invalid_json = |run: &RunResult| -> Json {
        match &run.invalid_last {
            Some((a, addr)) => Json::Arr(vec![Json::int(*a), Json::str(addr)]),
            None => Json::Null,
        }
    };
    let err_json = |run: &RunResult| -> Json {
        match &run.error {
            Some(e) => Json::str(&e.chars().take(160).collect::<String>()),
            None => Json::Null,
        }
    };
    let mut base = obj(vec![
        ("rbw_a", set_json(&rbw_a)),
        ("rbw_b", set_json(&rbw_b)),
        ("stack_a", ints_json(&stack_rbw_a)),
        ("stack_b", ints_json(&stack_rbw_b)),
        ("exit_a", run_a.exit_json()),
        ("exit_b", run_b.exit_json()),
        ("insns_a", Json::int(run_a.insns as i64)),
        ("insns_b", Json::int(run_b.insns as i64)),
        (
            "stubbed",
            Json::int((run_a.stubbed.len() + run_b.stubbed.len()) as i64),
        ),
        (
            "demand_mapped",
            Json::int((run_a.demand_mapped + run_b.demand_mapped) as i64),
        ),
        ("seconds", float_json(round4(run_a.seconds + run_b.seconds))),
        ("error_a", err_json(&run_a)),
        ("error_b", err_json(&run_b)),
        ("hot_a", hot_json(&run_a)),
        ("hot_b", hot_json(&run_b)),
        ("invalid_a", invalid_json(&run_a)),
        ("invalid_b", invalid_json(&run_b)),
        (
            "tail_a",
            Json::Arr(run_a.tail_pcs.iter().map(|s| Json::str(s)).collect()),
        ),
        (
            "tail_b",
            Json::Arr(run_b.tail_pcs.iter().map(|s| Json::str(s)).collect()),
        ),
    ]);
    let terminal = |r: &str| r == "returned" || r == "cycle";
    let ea = run_a.exit_reason.clone();
    let eb = run_b.exit_reason.clone();
    let stack_agree = if need_stack {
        stack_rbw_a == stack_rbw_b
    } else {
        true
    };

    fn observed(
        base: &mut Json,
        rbw: &BTreeSet<i64>,
        stack: &[i64],
        run_c: &RunResult,
        run_d: &RunResult,
        kind: Option<&str>,
        std_a: &RunResult,
        std_b: &RunResult,
    ) {
        if let Some(kind) = kind {
            base.set("rescue", Json::str(kind));
            base.set("std_exit_a", std_a.exit_json());
            base.set("std_exit_b", std_b.exit_json());
            let cur = base.get("stubbed").and_then(|v| v.as_i64()).unwrap_or(0);
            base.set(
                "stubbed",
                Json::int(cur + (run_c.stubbed.len() + run_d.stubbed.len()) as i64),
            );
        }
        base.set("exit_a", run_c.exit_json());
        base.set("exit_b", run_d.exit_json());
        base.set("insns_a", Json::int(run_c.insns as i64));
        base.set("insns_b", Json::int(run_d.insns as i64));
        base.set("rbw_a", set_json(rbw));
        base.set("rbw_b", set_json(rbw));
        base.set("stack_a", ints_json(stack));
        base.set("stack_b", ints_json(stack));
        base.set("verdict", Json::str("observed"));
        base.set("stack_rbw", ints_json(stack));
        base.set("unicorn_rbw", set_json(rbw));
        base.set(
            "unicorn_argc",
            Json::int(if rbw.is_empty() {
                0
            } else {
                rbw.iter().max().unwrap() + 1
            }),
        );
        let prefix = if rbw.is_empty() {
            true
        } else {
            rbw.iter().copied().collect::<Vec<_>>()
                == (0..rbw.len() as i64).collect::<Vec<_>>()
        };
        base.set("unicorn_prefix", Json::Bool(prefix));
    }

    if terminal(&ea)
        && terminal(&eb)
        && rbw_a == rbw_b
        && stack_agree
        && ctx.exact(&rbw_a, &stack_rbw_a)
    {
        observed(
            &mut base,
            &rbw_a,
            &stack_rbw_a,
            &run_a,
            &run_b,
            None,
            &run_a,
            &run_b,
        );
        return base;
    }

    // rescue: zero-scratch, then small-args
    if rbw_a == rbw_b && stack_agree && !(terminal(&ea) && terminal(&eb)) {
        let rescue = |machine_fn: &mut dyn FnMut(&str) -> Rc<MachineTemplate>,
                      regs_c: [u32; 4],
                      stub_c: u32,
                      stack_c: &[u32],
                      regs_d: [u32; 4],
                      stub_d: u32,
                      stack_d: &[u32],
                      fill: &str|
         -> Option<(RunResult, RunResult)> {
            let run_c = run_once(
                &machine_fn(fill),
                start_va,
                regs_c,
                &StubR0::Single(stub_c),
                stack_c,
            );
            let run_d = run_once(
                &machine_fn(fill),
                start_va,
                regs_d,
                &StubR0::Single(stub_d),
                stack_d,
            );
            let rbw_c = rbw_of(&run_c);
            let rbw_d = rbw_of(&run_d);
            let stack_ok = !need_stack
                || (run_c.stack_rbw == stack_rbw_a && run_d.stack_rbw == stack_rbw_a);
            if terminal(&run_c.exit_reason)
                && terminal(&run_d.exit_reason)
                && rbw_c == rbw_a
                && rbw_d == rbw_a
                && stack_ok
            {
                Some((run_c, run_d))
            } else {
                None
            }
        };
        let mut rescued = rescue(
            machine_fn,
            regs_a,
            SCRATCH_BASE + 3840,
            &stack_a,
            regs_b,
            0,
            &stack_b,
            "zero",
        );
        let mut kind = "zero-scratch";
        if rescued.is_none() {
            let small_a: [u32; 4] = [16, 17, 18, 19];
            let small_b: [u32; 4] = [32, 33, 34, 35];
            let stack_small_a: Vec<u32> = (0..16).map(|i| 20 + i).collect();
            let stack_small_b: Vec<u32> = (0..16).map(|i| 36 + i).collect();
            rescued = rescue(
                machine_fn,
                small_a,
                SCRATCH_BASE + 3840,
                &stack_small_a,
                small_b,
                0,
                &stack_small_b,
                "self",
            );
            kind = "small-args";
        }
        if let Some((run_c, run_d)) = rescued {
            if ctx.exact(&rbw_a, &stack_rbw_a) {
                observed(
                    &mut base,
                    &rbw_a,
                    &stack_rbw_a,
                    &run_c,
                    &run_d,
                    Some(kind),
                    &run_a,
                    &run_b,
                );
                return base;
            }
        }
    }

    // success families
    if (filed.is_some() || placeholder)
        && !ctx.beyond(&rbw_a, &stack_rbw_a)
        && !ctx.beyond(&rbw_b, &stack_rbw_b)
    {
        let typed = |base_ptr: u32, base_small: u32| -> Vec<u32> {
            (0..20usize)
                .map(|i| {
                    let t = arg_types
                        .and_then(|types| types.get(i))
                        .map(|s| s.as_str())
                        .unwrap_or("");
                    let tu = t.to_uppercase();
                    if tu.contains("STR") || tu.contains("CHAR") || tu.contains("WCHAR") {
                        base_ptr + 1024 + i as u32 * 256
                    } else if t.contains('*')
                        || tu.contains("LPVOID")
                        || tu.contains("PVOID")
                        || (tu.contains("HANDLE") && tu.contains("PTR"))
                    {
                        base_ptr + i as u32 * 256
                    } else if tu.contains("HANDLE") || tu.contains("HWND") || tu.contains("HKEY")
                    {
                        256 + base_small + i as u32 * 16
                    } else if t.contains('(') {
                        SCRATCH_BASE + 59392
                    } else {
                        base_small + i as u32
                    }
                })
                .collect()
        };
        let mix = |base_ptr: u32, base_small: u32, parity: usize| -> Vec<u32> {
            (0..20usize)
                .map(|i| {
                    if i % 2 == parity {
                        base_ptr + i as u32 * 256
                    } else {
                        base_small + i as u32
                    }
                })
                .collect()
        };
        type Fam = (&'static str, Vec<u32>, Vec<u32>, &'static str, StubR0, StubR0);
        let ptr_a: Vec<u32> = (0..4)
            .map(|i| SCRATCH_BASE + i * 256)
            .chain((0..16).map(|i| SCRATCH_BASE + 4096 + i * 256))
            .collect();
        let ptr_b: Vec<u32> = (0..4)
            .map(|i| SCRATCH_BASE + 2048 + i * 256)
            .chain((0..16).map(|i| SCRATCH_BASE + 8192 + i * 256))
            .collect();
        let stub_a = StubR0::Single(SCRATCH_BASE + 3584);
        let stub_b = StubR0::Single(SCRATCH_BASE + 3328);
        let mut families: Vec<Fam> = vec![
            ("success-object", ptr_a.clone(), ptr_b.clone(), "object", stub_a.clone(), stub_b.clone()),
            ("success-seeded", ptr_a.clone(), ptr_b.clone(), "seedptr", stub_a.clone(), stub_b.clone()),
            ("success-string", ptr_a.clone(), ptr_b.clone(), "string", stub_a.clone(), stub_b.clone()),
            (
                "success-small",
                (0..20).map(|i| 16 + i).collect(),
                (0..20).map(|i| 32 + i).collect(),
                "object",
                stub_a.clone(),
                stub_b.clone(),
            ),
        ];
        if arg_types.is_some() {
            families.push((
                "success-typed",
                typed(SCRATCH_BASE, 16),
                typed(SCRATCH_BASE + 2048, 32),
                "object",
                stub_a.clone(),
                stub_b.clone(),
            ));
        }
        families.extend([
            ("success-mixed-even", mix(SCRATCH_BASE, 16, 0), mix(SCRATCH_BASE + 2048, 32, 0), "object", stub_a.clone(), stub_b.clone()),
            ("success-mixed-odd", mix(SCRATCH_BASE, 16, 1), mix(SCRATCH_BASE + 2048, 32, 1), "object", stub_a.clone(), stub_b.clone()),
            ("success-stub-zero", ptr_a.clone(), ptr_b.clone(), "object", StubR0::Single(0), StubR0::Single(0)),
            ("success-stub-one", ptr_a.clone(), ptr_b.clone(), "object", StubR0::Single(1), StubR0::Single(1)),
            (
                "success-stub-seq",
                ptr_a.clone(),
                ptr_b.clone(),
                "object",
                StubR0::Seq(vec![SCRATCH_BASE + 3584, 0, 1]),
                StubR0::Seq(vec![SCRATCH_BASE + 3328, 0, 1]),
            ),
            ("success-vtable", ptr_a.clone(), ptr_b.clone(), "vtable", stub_a.clone(), stub_b.clone()),
            ("success-zero-struct", ptr_a.clone(), ptr_b.clone(), "zero", stub_a.clone(), stub_b.clone()),
            ("success-ones", ptr_a.clone(), ptr_b.clone(), "ones", StubR0::Single(1), StubR0::Single(1)),
            ("success-seeded-stubzero", ptr_a.clone(), ptr_b.clone(), "seedptr", StubR0::Single(0), StubR0::Single(0)),
        ]);
        for (kind, vals_a, vals_b, fill, fam_stub_a, fam_stub_b) in families {
            let ra: [u32; 4] = vals_a[..4].try_into().unwrap();
            let rb: [u32; 4] = vals_b[..4].try_into().unwrap();
            let run_c = run_once(&machine_fn(fill), start_va, ra, &fam_stub_a, &vals_a[4..]);
            let run_d = run_once(&machine_fn(fill), start_va, rb, &fam_stub_b, &vals_b[4..]);
            let rbw_c = rbw_of(&run_c);
            let rbw_d = rbw_of(&run_d);
            let stack_c = run_c.stack_rbw.clone();
            let stack_d = run_d.stack_rbw.clone();
            if ctx.beyond(&rbw_c, &stack_c) || ctx.beyond(&rbw_d, &stack_d) {
                break;
            }
            if terminal(&run_c.exit_reason)
                && terminal(&run_d.exit_reason)
                && rbw_c == rbw_d
                && (!need_stack || stack_c == stack_d)
                && ctx.exact(&rbw_c, &stack_c)
                && (!rbw_c.is_empty() || !stack_c.is_empty())
            {
                base.set("std_rbw_a", set_json(&rbw_a));
                base.set("std_rbw_b", set_json(&rbw_b));
                observed(
                    &mut base,
                    &rbw_c,
                    &stack_c,
                    &run_c,
                    &run_d,
                    Some(kind),
                    &run_a,
                    &run_b,
                );
                return base;
            }
            if (placeholder || filed == Some(0))
                && rbw_a.is_empty()
                && rbw_b.is_empty()
                && stack_rbw_a.is_empty()
                && stack_rbw_b.is_empty()
                && run_c.exit_reason == "returned"
                && run_d.exit_reason == "returned"
                && rbw_c.is_empty()
                && rbw_d.is_empty()
                && stack_c.is_empty()
                && stack_d.is_empty()
            {
                base.set("std_rbw_a", set_json(&rbw_a));
                base.set("std_rbw_b", set_json(&rbw_b));
                base.set("empty_return", Json::str(kind));
                observed(
                    &mut base,
                    &BTreeSet::new(),
                    &[],
                    &run_c,
                    &run_d,
                    Some(kind),
                    &run_a,
                    &run_b,
                );
                return base;
            }
        }
    }

    if terminal(&ea) && terminal(&eb) && rbw_a == rbw_b && stack_agree {
        observed(
            &mut base,
            &rbw_a,
            &stack_rbw_a,
            &run_a,
            &run_b,
            None,
            &run_a,
            &run_b,
        );
        return base;
    }
    if ea != eb || rbw_a != rbw_b || !stack_agree {
        base.set("verdict", Json::str("inconclusive-variant-diverge"));
        return base;
    }
    base.set("verdict", Json::str(&format!("inconclusive-exit-{ea}")));
    base
}

// ---------------------------------------------------------------------------
// apply_pseudo_dynamic_rule
// ---------------------------------------------------------------------------

const RULE_TAG: &str = "layers:pseudo-dynamic:agree";

fn parse_filed(entry: &Json) -> (Option<i64>, Option<Vec<String>>) {
    let proto = fs(entry, "prototype").unwrap_or("");
    let proto = proto.trim_end_matches(';');
    let (_ret, types, argc) = parse_prototype(proto);
    let filed = argc.map(|a| a as i64);
    let types = if types.is_empty() { None } else { Some(types) };
    (filed, types)
}

fn json_escape(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn observation_cache_key(
    image_digest: &str,
    module: &str,
    key: &str,
    start_va: u32,
    end_va: u32,
    filed: Option<i64>,
    placeholder: bool,
    sealed_zero: bool,
    arg_types: Option<&[String]>,
) -> String {
    // Code digest identifies this Rust implementation; entries are
    // not shared with the Python/Unicorn implementation.
    let code_digest = sha256_hex(b"rust-pseudo-dynamic-6");
    let types_str = match arg_types {
        Some(types) => types
            .iter()
            .map(|t| json_escape(t))
            .collect::<Vec<_>>()
            .join(", "),
        None => String::new(),
    };
    let filed_str = filed.map(|f| f.to_string()).unwrap_or("null".into());
    let payload = format!(
        "[{}, {}, {}, {}, {}, {}, {}, {}, {}, [{}]]",
        json_escape(image_digest),
        json_escape(&code_digest),
        json_escape(module),
        json_escape(key),
        start_va,
        end_va,
        filed_str,
        placeholder,
        sealed_zero,
        types_str
    );
    sha256_hex(payload.as_bytes())
}

pub fn image_digest(module_pe: &[(String, Vec<u8>)]) -> String {
    let mut buf: Vec<u8> = Vec::new();
    for (name, data) in module_pe {
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&sha256(data));
    }
    sha256_hex(&buf)
}

/// Port of apply_pseudo_dynamic_rule. `module_pe` is the ordered
/// (lowercase name, bytes) list; `analyses` is the layer analyses
/// array. Returns (changes, stats, detail).

/// Debug helper: observe one export with fresh templates.
pub fn debug_observe(
    module_pe: &[(String, Vec<u8>)],
    mlow: &str,
    key: &str,
    filed: Option<i64>,
) -> Json {
    let pe_map: HashMap<&str, &[u8]> = module_pe
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let data = pe_map[mlow];
    let pe = crate::pe::parse_pe(data).expect("pe");
    let pd = crate::pdata::parse_pdata(&pe, data);
    let mut start_va = 0u32;
    let mut end_va = 0u32;
    for e in &pe.exports {
        let k = e
            .name
            .clone()
            .unwrap_or_else(|| format!("Ordinal_{}", e.ordinal));
        if k == key {
            let rva = e.rva & !1;
            let (end, _) = pd.scan_bounds(rva, 0);
            start_va = pe.image_base.wrapping_add(rva);
            end_va = pe.image_base.wrapping_add(end);
        }
    }
    let ordered: Vec<String> = std::iter::once(mlow.to_string())
        .chain(
            module_pe
                .iter()
                .map(|(n, _)| n.clone())
                .filter(|n| n != mlow),
        )
        .collect();
    let mut cache: HashMap<String, Rc<MachineTemplate>> = HashMap::new();
    let mut base: Option<Rc<MachineTemplate>> = None;
    let mut machine_fn = |fill: &str| -> Rc<MachineTemplate> {
        if let Some(t) = cache.get(fill) {
            return t.clone();
        }
        let mods: Vec<(String, &[u8])> = ordered
            .iter()
            .map(|n| (n.clone(), pe_map[n.as_str()]))
            .collect();
        let b = match &base {
            Some(b) => b.clone(),
            None => {
                let b = Rc::new(build_machine(&mods, "self"));
                base = Some(b.clone());
                b
            }
        };
        let t = if fill == "self" {
            b
        } else {
            Rc::new(machine_variant(&b, &mods, fill))
        };
        cache.insert(fill.to_string(), t.clone());
        t
    };
    observe_function(
        &mut machine_fn,
        &pe,
        data,
        start_va,
        end_va,
        filed.map(|f| f >= 5).unwrap_or(false) || filed == Some(0),
        filed,
        filed == Some(0),
        false,
        None,
    )
}

pub fn apply_pseudo_dynamic(
    results: &mut Json,
    analyses: &Json,
    module_pe: &[(String, Vec<u8>)],
    cache_dir: Option<&Path>,
    progress: &mut dyn FnMut(&str),
) -> (Vec<Json>, Json, Vec<Json>) {
    let mut stats = obj(vec![
        ("applied", Json::Bool(false)),
        ("candidates", Json::int(0)),
        ("observed", Json::int(0)),
        ("agree", Json::int(0)),
        ("lifted", Json::int(0)),
        ("cycle_lifts", Json::int(0)),
        ("rescue_lifts", Json::int(0)),
        ("success_lifts", Json::int(0)),
        ("stack_lifts", Json::int(0)),
        ("none_candidates", Json::int(0)),
        ("none_medium", Json::int(0)),
        ("none_low", Json::int(0)),
        ("inconclusive", obj(vec![])),
        ("cache_hits", Json::int(0)),
        ("cache_misses", Json::int(0)),
        ("seconds", float_json(0.0)),
    ]);
    let mut changes: Vec<Json> = Vec::new();
    let mut detail: Vec<Json> = Vec::new();
    let bump = |stats: &mut Json, key: &str| {
        let cur = stats.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
        stats.set(key, Json::int(cur + 1));
    };
    if module_pe.is_empty() {
        stats.set("reason", Json::str("no-module-bytes"));
        return (changes, stats, detail);
    }
    let mut owncode: HashMap<(String, String), Json> = HashMap::new();
    let mut exports: HashMap<(String, String), Json> = HashMap::new();
    for a in analyses.as_arr().unwrap_or(&[]) {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(own) = a.get("owncode") {
            for (key, v) in own.fields() {
                owncode.insert((module.clone(), key.clone()), v.clone());
            }
        }
        for e in farr(a, "exports") {
            if let Some(key) = fs(e, "key") {
                exports.insert((module.clone(), key.to_string()), e.clone());
            }
        }
    }
    let modules: Vec<String> = module_pe.iter().map(|(n, _)| n.clone()).collect();
    let pe_map: HashMap<&str, &[u8]> = module_pe
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let digest = if cache_dir.is_some() {
        Some(image_digest(module_pe))
    } else {
        None
    };
    // Templates are cached for the current candidate module only
    // (fill variants share pages copy-on-write with the base).
    let mut template_cache: HashMap<String, Rc<MachineTemplate>> = HashMap::new();
    let mut template_base: Option<Rc<MachineTemplate>> = None;
    let mut template_module = String::new();
    let t_start = Instant::now();
    for module in sorted_keys(results) {
        let mlow = module.to_lowercase();
        let data: &[u8] = match pe_map.get(mlow.as_str()) {
            Some(d) => d,
            None => continue,
        };
        let ordered: Vec<String> = std::iter::once(mlow.clone())
            .chain(modules.iter().filter(|n| *n != &mlow).cloned())
            .collect();
        let pe = match parse_pe(data) {
            Ok(pe) => pe,
            Err(_) => continue,
        };
        let pd = parse_pdata(&pe, data);
        let starts = pd.starts();
        let keys = match results.get(&module) {
            Some(m) => sorted_keys(m),
            None => continue,
        };
        for key in keys {
            let entry = match results.get(&module).and_then(|m| m.get(&key)) {
                Some(e) => e.clone(),
                None => continue,
            };
            let tier = fs(&entry, "sig_confidence").unwrap_or("").to_string();
            if tier != "low" && tier != "none" {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            let (filed, arg_types) = parse_filed(&entry);
            let prototype = fs(&entry, "prototype").unwrap_or("").to_string();
            let placeholder = filed == Some(0) && prototype.starts_with("void *");
            if tier == "low" && !placeholder {
                match filed {
                    Some(f) if (0..=4 + MAX_STACK_ARGS).contains(&f) => {}
                    _ => continue,
                }
            } else if tier == "none" {
                if filed != Some(0) || !prototype.starts_with("void *") {
                    continue;
                }
            }
            let own = match owncode.get(&(mlow.clone(), key.clone())) {
                Some(o) if o.truthy() => o.clone(),
                _ => continue,
            };
            let is_stub = own
                .get("is_stub")
                .map(|v| v.truthy())
                .unwrap_or(false);
            let ic = own.get("internal_callee").cloned();
            let stub_ic_candidate = is_stub
                && !placeholder
                && ic
                    .as_ref()
                    .and_then(|v| v.get("wrapper_argc"))
                    .and_then(|v| v.as_i64())
                    .map(|w| Some(w) != filed)
                    .unwrap_or(false);
            let origins = farr(&own, "call_arg_origin");
            let stub_wrap_candidate = is_stub
                && placeholder
                && farr(&own, "call_targets").len() == 1
                && origins.len() == 1
                && origins[0]
                    .as_arr()
                    .and_then(|a| a.get(1))
                    .and_then(|v| v.as_arr())
                    .map(|a| {
                        a.iter().filter_map(|x| x.as_i64()).collect::<Vec<_>>()
                            == vec![0, 1, 2, 3]
                            && a.len() == 4
                    })
                    .unwrap_or(false)
                && !own.get("rbw_regs").map(|v| v.truthy()).unwrap_or(false)
                && farr(&own, "jumpthrough_targets").is_empty();
            if is_stub && !stub_ic_candidate && !stub_wrap_candidate {
                continue;
            }
            let wrapper_shape = fs(&own, "wrapper_shape").map(|s| s.to_string());
            let is_alias = own
                .get("is_tailcall_alias")
                .map(|v| v.truthy())
                .unwrap_or(false)
                || wrapper_shape.as_deref() == Some("tailcall-alias");
            if placeholder
                && !stub_wrap_candidate
                && !matches!(
                    wrapper_shape.as_deref(),
                    None | Some("none") | Some("tailcall-alias")
                )
            {
                continue;
            }
            if placeholder {
                let ev0 = evidence_of(&entry);
                if ev0
                    .iter()
                    .any(|t| t.contains("-agree") && t.contains("callsites:"))
                {
                    continue;
                }
                if stream_entry_verb(&key).is_some() {
                    continue;
                }
            }
            let n_ins = fi(&own, "n_insns").unwrap_or(0);
            if !is_alias && !(2..=1000).contains(&n_ins) {
                continue;
            }
            let exp = match exports.get(&(mlow.clone(), key.clone())) {
                Some(e) => e.clone(),
                None => continue,
            };
            if exp.get("forwarder").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            let exp_rva = fi(&exp, "rva").unwrap_or(0);
            let rva = (exp_rva as u32) & !1;
            if rva == 0 {
                continue;
            }
            if exp_rva & 1 != 0 {
                continue;
            }
            let evidence = evidence_of(&entry);
            let blocks: Vec<&str> = BLOCK_SUBSTRINGS
                .iter()
                .copied()
                .filter(|b| !(stub_ic_candidate && *b == "split"))
                .collect();
            if evidence
                .iter()
                .any(|t| blocks.iter().any(|b| t.contains(b)))
            {
                continue;
            }
            let (mut end, _thumb) = pd.scan_bounds(rva, 0);
            if end == 0 || end <= rva {
                let idx = starts.partition_point(|s| *s <= rva);
                if idx >= starts.len() {
                    continue;
                }
                end = starts[idx];
                if end <= rva {
                    continue;
                }
            }
            bump(&mut stats, "candidates");
            if tier == "none" {
                bump(&mut stats, "none_candidates");
            }
            let candidates = stats.get("candidates").and_then(|v| v.as_i64()).unwrap_or(0);
            if candidates % 5 == 0 {
                let lifted = stats.get("lifted").and_then(|v| v.as_i64()).unwrap_or(0);
                progress(&format!(
                    "pseudo-dynamic: {lifted} lifts ({candidates} candidates)"
                ));
            }
            let sealed_zero = own
                .get("sealed_zero")
                .map(|v| v.truthy())
                .unwrap_or(false);
            let start_va = pe.image_base.wrapping_add(rva);
            let end_va = pe.image_base.wrapping_add(end);
            let mut obs: Option<Json> = None;
            let mut cache_path: Option<PathBuf> = None;
            if let (Some(cache_dir), Some(digest)) = (cache_dir, digest.as_ref()) {
                let cache_key = observation_cache_key(
                    digest,
                    &mlow,
                    &key,
                    start_va,
                    end_va,
                    filed,
                    placeholder,
                    sealed_zero,
                    arg_types.as_deref(),
                );
                let path = cache_dir
                    .join("pseudo-dynamic")
                    .join(format!("{cache_key}.json"));
                match std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| Json::parse(&text).ok())
                {
                    Some(v) => {
                        obs = Some(v);
                        bump(&mut stats, "cache_hits");
                    }
                    None => bump(&mut stats, "cache_misses"),
                }
                cache_path = Some(path);
            }
            let obs = match obs {
                Some(o) => o,
                None => {
                    if template_module != mlow {
                        template_cache.clear();
                        template_base = None;
                        template_module = mlow.clone();
                    }
                    let ordered_ref = &ordered;
                    let pe_map_ref = &pe_map;
                    let cache_ref = &mut template_cache;
                    let base_ref = &mut template_base;
                    let mut machine_fn = |fill: &str| -> Rc<MachineTemplate> {
                        if let Some(t) = cache_ref.get(fill) {
                            return t.clone();
                        }
                        let mods: Vec<(String, &[u8])> = ordered_ref
                            .iter()
                            .map(|n| (n.clone(), pe_map_ref[n.as_str()]))
                            .collect();
                        let base = match base_ref {
                            Some(b) => b.clone(),
                            None => {
                                let b = Rc::new(build_machine(&mods, "self"));
                                *base_ref = Some(b.clone());
                                b
                            }
                        };
                        let template = if fill == "self" {
                            base
                        } else {
                            Rc::new(machine_variant(&base, &mods, fill))
                        };
                        cache_ref.insert(fill.to_string(), template.clone());
                        template
                    };
                    let obs = observe_function(
                        &mut machine_fn,
                        &pe,
                        data,
                        start_va,
                        end_va,
                        filed.map(|f| f >= 5).unwrap_or(false) || placeholder,
                        filed,
                        placeholder,
                        sealed_zero,
                        arg_types.as_deref(),
                    );
                    if let Some(path) = &cache_path {
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let tmp = path.with_extension("json.tmp");
                        if std::fs::write(&tmp, obs.to_compact()).is_ok() {
                            let _ = std::fs::rename(&tmp, path);
                        }
                    }
                    obs
                }
            };
            stats.set(
                "seconds",
                float_json(round4(t_start.elapsed().as_secs_f64())),
            );
            let exit_reason = |obs: &Json, field: &str| -> Json {
                obs.get(field)
                    .and_then(|e| e.get("reason"))
                    .cloned()
                    .unwrap_or(Json::Null)
            };
            detail.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("tier", Json::str(&tier)),
                ("sealed_zero", Json::Bool(sealed_zero)),
                (
                    "filed_argc",
                    filed.map(Json::int).unwrap_or(Json::Null),
                ),
                (
                    "verdict",
                    obs.get("verdict").cloned().unwrap_or(Json::Null),
                ),
                ("exit_a", exit_reason(&obs, "exit_a")),
                ("exit_b", exit_reason(&obs, "exit_b")),
                (
                    "exit_pc_a",
                    obs.get("exit_a")
                        .and_then(|e| e.get("exit_pc"))
                        .cloned()
                        .unwrap_or(Json::Null),
                ),
                (
                    "insns",
                    Json::Arr(vec![
                        obs.get("insns_a").cloned().unwrap_or(Json::Null),
                        obs.get("insns_b").cloned().unwrap_or(Json::Null),
                    ]),
                ),
                (
                    "stubbed",
                    obs.get("stubbed").cloned().unwrap_or(Json::Null),
                ),
                (
                    "demand",
                    obs.get("demand_mapped").cloned().unwrap_or(Json::Null),
                ),
                (
                    "rescue",
                    obs.get("rescue").cloned().unwrap_or(Json::Null),
                ),
                ("rbw_a", obs.get("rbw_a").cloned().unwrap_or(Json::Null)),
                ("rbw_b", obs.get("rbw_b").cloned().unwrap_or(Json::Null)),
                (
                    "stack_a",
                    obs.get("stack_a").cloned().unwrap_or(Json::Null),
                ),
                (
                    "stack_b",
                    obs.get("stack_b").cloned().unwrap_or(Json::Null),
                ),
                (
                    "error_a",
                    obs.get("error_a").cloned().unwrap_or(Json::Null),
                ),
                (
                    "error_b",
                    obs.get("error_b").cloned().unwrap_or(Json::Null),
                ),
                ("hot_a", obs.get("hot_a").cloned().unwrap_or(Json::Null)),
                ("hot_b", obs.get("hot_b").cloned().unwrap_or(Json::Null)),
                (
                    "invalid_a",
                    obs.get("invalid_a").cloned().unwrap_or(Json::Null),
                ),
                (
                    "invalid_b",
                    obs.get("invalid_b").cloned().unwrap_or(Json::Null),
                ),
                (
                    "tail_a",
                    obs.get("tail_a").cloned().unwrap_or(Json::Null),
                ),
                (
                    "tail_b",
                    obs.get("tail_b").cloned().unwrap_or(Json::Null),
                ),
                (
                    "alias_argc",
                    own.get("alias_argc").cloned().unwrap_or(Json::Null),
                ),
            ]));
            let verdict = fs(&obs, "verdict").unwrap_or("").to_string();
            if verdict != "observed" {
                let inc = stats.get_mut("inconclusive").unwrap();
                let cur = inc.get(&verdict).and_then(|v| v.as_i64()).unwrap_or(0);
                inc.set(&verdict, Json::int(cur + 1));
                continue;
            }
            bump(&mut stats, "observed");
            if stub_wrap_candidate {
                continue;
            }
            let old_proto = entry.get("prototype").cloned().unwrap_or(Json::Null);
            let mut new_proto = old_proto.clone();
            let mut new_tier = "medium";
            let unicorn_rbw: Vec<i64> = obs
                .get("unicorn_rbw")
                .and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                .unwrap_or_default();
            let stack_rbw: Vec<i64> = obs
                .get("stack_rbw")
                .and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                .unwrap_or_default();
            if placeholder {
                if sealed_zero && unicorn_rbw.is_empty() && stack_rbw.is_empty() {
                    let ret = if evidence_of(&entry)
                        .iter()
                        .any(|t| t == "owncode:no-retval")
                    {
                        "void"
                    } else {
                        "DWORD"
                    };
                    new_proto = Json::str(&format!("{ret} {key}(void);"));
                } else {
                    let mut k: i64 = if unicorn_rbw.is_empty() {
                        0
                    } else {
                        unicorn_rbw.iter().max().unwrap() + 1
                    };
                    if !stack_rbw.is_empty() {
                        k = k.max(4 + stack_rbw.iter().max().unwrap() + 1);
                    }
                    let want_rbw: Vec<i64> = (0..k.min(4)).collect();
                    let want_stack: Vec<i64> = if k > 4 {
                        (0..k - 4).collect()
                    } else {
                        Vec::new()
                    };
                    if k < 1 || unicorn_rbw != want_rbw || stack_rbw != want_stack {
                        continue;
                    }
                    let ret = if evidence_of(&entry)
                        .iter()
                        .any(|t| t == "owncode:no-retval")
                    {
                        "void"
                    } else {
                        "DWORD"
                    };
                    let args = (0..k)
                        .map(|i| format!("DWORD a{i}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    new_proto = Json::str(&format!("{ret} {key}({args});"));
                    new_tier = "low";
                }
            } else if filed == Some(0) {
                continue;
            } else if filed.map(|f| f >= 5).unwrap_or(false) {
                if unicorn_rbw != vec![0, 1, 2, 3] {
                    continue;
                }
                if stack_rbw != (0..filed.unwrap() - 4).collect::<Vec<_>>() {
                    continue;
                }
            } else {
                let prefix = obs
                    .get("unicorn_prefix")
                    .map(|v| v.truthy())
                    .unwrap_or(false);
                if !prefix {
                    continue;
                }
                if obs.get("unicorn_argc").and_then(|v| v.as_i64()) != filed {
                    continue;
                }
            }
            bump(&mut stats, "agree");
            let mut ev = evidence_of(&entry);
            if !ev.iter().any(|t| t == RULE_TAG) {
                ev.push(RULE_TAG.to_string());
            }
            if let Some(entry_mut) = results
                .get_mut(&module)
                .and_then(|m| m.get_mut(&key))
            {
                entry_mut.set("sig_confidence", Json::str(new_tier));
                set_evidence(entry_mut, ev);
                if placeholder {
                    entry_mut.set("prototype", new_proto.clone());
                    entry_mut.set("sig_source", Json::str("inferred"));
                }
            }
            if placeholder {
                if new_tier == "medium" {
                    bump(&mut stats, "none_medium");
                } else {
                    bump(&mut stats, "none_low");
                }
            }
            bump(&mut stats, "lifted");
            let exits = vec![
                exit_reason(&obs, "exit_a"),
                exit_reason(&obs, "exit_b"),
            ];
            if exits.iter().any(|e| e.as_str() == Some("cycle")) {
                bump(&mut stats, "cycle_lifts");
            }
            if let Some(rescue) = fs(&obs, "rescue") {
                bump(&mut stats, "rescue_lifts");
                if rescue.starts_with("success-") {
                    bump(&mut stats, "success_lifts");
                }
            }
            if tier == "low" && filed.map(|f| f >= 5).unwrap_or(false) {
                bump(&mut stats, "stack_lifts");
            }
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("old_prototype", old_proto),
                ("new_prototype", new_proto),
                ("old_tier", Json::str(&tier)),
                ("new_tier", Json::str(new_tier)),
                ("tags_added", Json::Arr(vec![Json::str(RULE_TAG)])),
                (
                    "filed_argc",
                    filed.map(Json::int).unwrap_or(Json::Null),
                ),
                (
                    "unicorn_rbw",
                    obs.get("unicorn_rbw").cloned().unwrap_or(Json::Null),
                ),
                (
                    "unicorn_stack_rbw",
                    obs.get("stack_rbw").cloned().unwrap_or(Json::Null),
                ),
                (
                    "unicorn_argc",
                    obs.get("unicorn_argc").cloned().unwrap_or(Json::Null),
                ),
                (
                    "stubbed_calls",
                    obs.get("stubbed").cloned().unwrap_or(Json::Null),
                ),
                (
                    "insns",
                    Json::Arr(vec![
                        obs.get("insns_a").cloned().unwrap_or(Json::Null),
                        obs.get("insns_b").cloned().unwrap_or(Json::Null),
                    ]),
                ),
                ("exits", Json::Arr(exits)),
                (
                    "rescue",
                    obs.get("rescue").cloned().unwrap_or(Json::Null),
                ),
            ]));
            let lifted = stats.get("lifted").and_then(|v| v.as_i64()).unwrap_or(0);
            let candidates = stats.get("candidates").and_then(|v| v.as_i64()).unwrap_or(0);
            progress(&format!(
                "pseudo-dynamic: {lifted} lifts ({candidates} candidates)"
            ));
        }
    }
    stats.set("applied", Json::Bool(true));
    stats.set(
        "seconds",
        float_json(round4(t_start.elapsed().as_secs_f64())),
    );
    (changes, stats, detail)
}
