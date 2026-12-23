//! RTTI structural record (proof catalog P88, cycle 238).
//!
//! Record-only extractor for the MSVC RTTI structure chain:
//! type descriptor -> CompleteObjectLocator -> class hierarchy
//! descriptor -> base class descriptors, and locator -> vtable
//! -> slot target identity.  The mangled type-name string is a
//! location marker only: its content is never stored, parsed or
//! used for any type decision (name semantics alone are
//! ineligible evidence).  No type decision reads this record;
//! it is the denominator for any future slot-contract
//! predicate, whose validation still needs a design-unused
//! holdout.  Cycle-238 census (185 modules): 1,088 strict type
//! descriptors in 26 modules, 891 complete chains
//! (descriptor + locator + hierarchy + vtable with >= 1 slot),
//! 12,836 slots over 4,943 distinct internal targets, and zero
//! slots resolving to an export of the same module -- the
//! structure describes internal classes only.

use crate::pe::PEFile;
use std::collections::{BTreeSet, HashMap};

/// One strict type descriptor and, when present, its strict
/// locator chain.  A descriptor with several strict locators
/// yields one record per locator; a descriptor with none yields
/// one record with the chain fields empty.  RVAs only; the
/// type name is not stored.
#[derive(Debug, Clone, PartialEq)]
pub struct RttiClass {
    pub td_rva: i64,
    /// "class" (.?AV) or "struct" (.?AU) marker kind.
    pub kind: &'static str,
    pub name_len: i64,
    pub col_rva: Option<i64>,
    /// Base-class count from the hierarchy descriptor.
    pub n_bases: Option<i64>,
    /// Type-descriptor RVAs of bases that resolve to a strict
    /// descriptor in the same module, in array order.
    pub base_td_rvas: Vec<i64>,
    pub vt_rva: Option<i64>,
    /// Slot target RVAs (Thumb bit cleared), in slot order.
    pub slot_rvas: Vec<i64>,
}

fn u32le(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

fn offset_to_rva(pe: &PEFile, off: usize) -> Option<u32> {
    for s in &pe.sections {
        let lo = s.raw_offset as usize;
        let hi = lo + s.raw_size as usize;
        if off >= lo && off < hi {
            return Some(s.virtual_address + (off - lo) as u32);
        }
    }
    None
}

/// Scan module bytes for strict RTTI structure chains
/// (cycle-238 preregistration definitions).  Strict type
/// descriptor: ".?AV"/".?AU" marker at name start, descriptor
/// start 8 bytes earlier inside a section, spare word zero,
/// name printable ASCII, NUL-terminated, length 4..=512.
/// Strict locator: aligned non-exec word equal to the
/// descriptor VA at the pTypeDescriptor field, signature 0,
/// offset/cdOffset < 0x10000, hierarchy pointer into module
/// data.  Strict hierarchy: signature 0, attributes < 0x100,
/// 1..=256 bases, base array into module data.  Vtable: aligned
/// non-exec word equal to the locator VA; slots are the
/// consecutive following words pointing into module exec
/// (Thumb bit allowed), capped at 512.
pub fn scan_rtti(pe: &PEFile, data: &[u8]) -> Vec<RttiClass> {
    let mut exec_ranges: Vec<(u32, u32)> = Vec::new();
    let mut data_ranges: Vec<(u32, u32)> = Vec::new();
    for s in &pe.sections {
        let lo = pe.image_base.wrapping_add(s.virtual_address);
        let hi = lo.wrapping_add(s.virtual_size.max(s.raw_size));
        if s.characteristics & 0x2000_0000 != 0 {
            exec_ranges.push((lo, hi));
        } else if s.characteristics & 0x4000_0000 != 0 {
            data_ranges.push((lo, hi));
        }
    }
    let in_ranges = |v: u32, rs: &[(u32, u32)]| {
        rs.iter().any(|(lo, hi)| v >= *lo && v < *hi)
    };

    // Strict type descriptors: VA -> (rva, kind, name_len).
    let mut td_by_va: HashMap<u32, (u32, &'static str, i64)> = HashMap::new();
    let mut td_order: Vec<u32> = Vec::new();
    for (pat, kind) in [(b".?AV".as_slice(), "class"), (b".?AU".as_slice(), "struct")] {
        let mut i = 0usize;
        while i + 4 <= data.len() {
            if &data[i..i + 4] == pat {
                if i >= 8 && u32le(data, i - 4) == 0 {
                    if let Some(td_rva) = offset_to_rva(pe, i - 8) {
                        let mut j = i;
                        while j < data.len()
                            && (0x20..0x7f).contains(&data[j])
                            && j - i <= 512
                        {
                            j += 1;
                        }
                        if j < data.len() && data[j] == 0 && j - i >= 4 {
                            let td_va = pe.image_base.wrapping_add(td_rva);
                            if td_by_va
                                .insert(td_va, (td_rva, kind, (j - i) as i64))
                                .is_none()
                            {
                                td_order.push(td_va);
                            }
                        }
                    }
                }
                i += 4;
            } else {
                i += 1;
            }
        }
    }
    if td_by_va.is_empty() {
        return Vec::new();
    }
    td_order.sort_by_key(|va| td_by_va[va].0);

    // Aligned word index over non-exec sections.
    let mut word_at: HashMap<u32, Vec<usize>> = HashMap::new();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 != 0 || s.raw_size == 0 {
            continue;
        }
        let start = s.raw_offset as usize;
        let end = (start + s.raw_size as usize).min(data.len());
        let mut o = start + ((4 - start % 4) % 4);
        while o + 4 <= end {
            word_at.entry(u32le(data, o)).or_default().push(o);
            o += 4;
        }
    }

    let mut out: Vec<RttiClass> = Vec::new();
    for td_va in &td_order {
        let (td_rva, kind, name_len) = td_by_va[td_va];
        // Strict locators for this descriptor.
        let mut cols: Vec<(u32, u32)> = Vec::new(); // (col_rva, chd_va)
        let mut col_seen: BTreeSet<u32> = BTreeSet::new();
        if let Some(offs) = word_at.get(td_va) {
            for &p in offs {
                if p < 12 {
                    continue;
                }
                let col_off = p - 12;
                let col_rva = match offset_to_rva(pe, col_off) {
                    Some(r) => r,
                    None => continue,
                };
                let sig = u32le(data, col_off);
                let off = u32le(data, col_off + 4);
                let cd = u32le(data, col_off + 8);
                let chd_va = u32le(data, p + 4);
                if sig == 0
                    && off < 0x10000
                    && cd < 0x10000
                    && in_ranges(chd_va, &data_ranges)
                    && col_seen.insert(col_rva)
                {
                    cols.push((col_rva, chd_va));
                }
            }
        }
        cols.sort_unstable();
        if cols.is_empty() {
            out.push(RttiClass {
                td_rva: td_rva as i64,
                kind,
                name_len,
                col_rva: None,
                n_bases: None,
                base_td_rvas: Vec::new(),
                vt_rva: None,
                slot_rvas: Vec::new(),
            });
            continue;
        }
        for (col_rva, chd_va) in cols {
            // Hierarchy descriptor and base list.
            let (mut n_bases, mut base_td_rvas) = (None, Vec::new());
            let chd_rva = chd_va.wrapping_sub(pe.image_base);
            if let Some(co) = pe.rva_to_offset(chd_rva) {
                let sig = u32le(data, co);
                let attr = u32le(data, co + 4);
                let nb = u32le(data, co + 8);
                let arr_va = u32le(data, co + 12);
                if sig == 0
                    && attr < 0x100
                    && (1..=256).contains(&nb)
                    && in_ranges(arr_va, &data_ranges)
                {
                    n_bases = Some(nb as i64);
                    let arr_rva = arr_va.wrapping_sub(pe.image_base);
                    if let Some(ao) = pe.rva_to_offset(arr_rva) {
                        for k in 0..nb as usize {
                            let bcd_va = u32le(data, ao + 4 * k);
                            if in_ranges(bcd_va, &data_ranges) {
                                let brva = bcd_va.wrapping_sub(pe.image_base);
                                if let Some(bo) = pe.rva_to_offset(brva) {
                                    let btd_va = u32le(data, bo);
                                    if let Some((br, _, _)) = td_by_va.get(&btd_va) {
                                        base_td_rvas.push(*br as i64);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Vtable: first aligned word equal to the locator VA
            // whose following slot run is non-empty; if none has
            // slots, the first candidate (empty run) is kept so
            // the locator-without-vtable shape stays visible.
            let col_va = pe.image_base.wrapping_add(col_rva);
            let (mut vt_rva, mut slot_rvas) = (None, Vec::new());
            if let Some(offs) = word_at.get(&col_va) {
                for &q in offs {
                    let mut slots: Vec<i64> = Vec::new();
                    let mut o = q + 4;
                    while slots.len() < 512 && o + 4 <= data.len() {
                        let v = u32le(data, o);
                        if !in_ranges(v & !1, &exec_ranges) {
                            break;
                        }
                        slots.push(
                            ((v & !1).wrapping_sub(pe.image_base)) as i64,
                        );
                        o += 4;
                    }
                    if vt_rva.is_none() || !slots.is_empty() {
                        vt_rva = offset_to_rva(pe, q + 4).map(|r| r as i64);
                        slot_rvas = slots;
                    }
                    if !slot_rvas.is_empty() {
                        break;
                    }
                }
            }
            out.push(RttiClass {
                td_rva: td_rva as i64,
                kind,
                name_len,
                col_rva: Some(col_rva as i64),
                n_bases,
                base_td_rvas,
                vt_rva,
                slot_rvas,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scan_rtti;
    use crate::pe::{PEFile, Section};

    const BASE: u32 = 0x1000_0000;

    fn pe_with_sections(sections: Vec<Section>) -> PEFile {
        PEFile {
            machine: 0,
            characteristics: 0,
            timestamp: 0,
            image_base: BASE,
            entry_rva: 0,
            subsystem: 0,
            subsystem_major: 0,
            subsystem_minor: 0,
            image_major: 0,
            image_minor: 0,
            sections,
            exports: Vec::new(),
            export_base: 0,
            export_dll_name: String::new(),
            imports: Vec::new(),
            has_resources: false,
            has_debug: false,
            data_directories: Vec::new(),
        }
    }

    fn section(name: &str, va: u32, raw_offset: u32, raw_size: u32, exec: bool) -> Section {
        Section {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: raw_size,
            raw_size,
            raw_offset,
            characteristics: if exec { 0x6000_0020 } else { 0x4000_0040 },
        }
    }

    fn put32(data: &mut [u8], off: usize, v: u32) {
        data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Synthetic module: .text RVA 0x1000 (file 0x200, size
    /// 0x100), .data RVA 0x2000 (file 0x400, size 0x400).
    /// One complete chain (class TD, COL, CHD with 2 bases of
    /// which one resolves, vtable with 3 slots then a data
    /// word), one struct TD without locator, and decoys: a
    /// marker with nonzero spare, a locator-shaped reference
    /// with nonzero signature, and a BCD-shaped word pointing
    /// at the TD (must not become a locator).
    #[test]
    fn chain_attribution() {
        let mut data = vec![0u8; 0x800];
        let d = 0x400usize; // .data file offset; RVA = 0x2000 + (off - d)
        let va = |off: usize| BASE + 0x2000 + (off - d) as u32;
        // TD1 at d+0x00: vt word (exec), spare 0, name.
        put32(&mut data, d, BASE + 0x1000);
        data[d + 8..d + 8 + 11].copy_from_slice(b".?AVAlpha@@");
        // TD2 (struct, no locator) at d+0x40.
        put32(&mut data, d + 0x40, BASE + 0x1004);
        data[d + 0x48..d + 0x48 + 10].copy_from_slice(b".?AUBeta@@");
        // Decoy marker with nonzero spare at d+0x80.
        put32(&mut data, d + 0x80, BASE + 0x1000);
        put32(&mut data, d + 0x84, 7);
        data[d + 0x88..d + 0x88 + 11].copy_from_slice(b".?AVGamma@@");
        // COL at d+0xC0: sig 0, offset 0, cd 0, pTD, pCHD.
        put32(&mut data, d + 0xCC, va(d));
        put32(&mut data, d + 0xD0, va(d + 0x100));
        // Decoy locator (sig nonzero) at d+0xE0.
        put32(&mut data, d + 0xE0, 1);
        put32(&mut data, d + 0xEC, va(d));
        put32(&mut data, d + 0xF0, va(d + 0x100));
        // BCD-shaped word pointing at TD1 at d+0x180 (its
        // "locator prefix" is zeros but pCHD slot is not data).
        put32(&mut data, d + 0x180, va(d));
        // CHD at d+0x100: sig 0, attr 0, nbase 2, array d+0x120.
        put32(&mut data, d + 0x108, 2);
        put32(&mut data, d + 0x10C, va(d + 0x120));
        // Base array: BCD1 -> TD2, BCD2 -> unresolved data word.
        put32(&mut data, d + 0x120, va(d + 0x140));
        put32(&mut data, d + 0x124, va(d + 0x160));
        put32(&mut data, d + 0x140, va(d + 0x40)); // BCD1.pTD = TD2
        put32(&mut data, d + 0x160, va(d + 0x1C0)); // BCD2.pTD = non-TD
        // Vtable: COL pointer at d+0x1A0, slots exec, exec|thumb,
        // exec, then a data word stops the run.
        put32(&mut data, d + 0x1A0, va(d + 0xC0));
        put32(&mut data, d + 0x1A4, BASE + 0x1010);
        put32(&mut data, d + 0x1A8, BASE + 0x1021);
        put32(&mut data, d + 0x1AC, BASE + 0x1030);
        put32(&mut data, d + 0x1B0, va(d));

        let pe = pe_with_sections(vec![
            section(".text", 0x1000, 0x200, 0x100, true),
            section(".data", 0x2000, 0x400, 0x400, false),
        ]);
        let recs = scan_rtti(&pe, &data);
        // Exactly TD1 chain + TD2 bare; decoys excluded.
        assert_eq!(recs.len(), 2, "{recs:?}");
        let r = &recs[0];
        assert_eq!(r.td_rva, 0x2000);
        assert_eq!(r.kind, "class");
        assert_eq!(r.name_len, 11);
        assert_eq!(r.col_rva, Some(0x20C0));
        assert_eq!(r.n_bases, Some(2));
        assert_eq!(r.base_td_rvas, vec![0x2040]);
        assert_eq!(r.vt_rva, Some(0x21A4));
        assert_eq!(r.slot_rvas, vec![0x1010, 0x1020, 0x1030]);
        let r2 = &recs[1];
        assert_eq!(r2.td_rva, 0x2040);
        assert_eq!(r2.kind, "struct");
        assert_eq!(r2.col_rva, None);
        assert!(r2.slot_rvas.is_empty());
    }

    #[test]
    fn no_rtti_no_records() {
        let data = vec![0u8; 0x400];
        let pe = pe_with_sections(vec![
            section(".text", 0x1000, 0x0, 0x100, true),
            section(".data", 0x2000, 0x100, 0x100, false),
        ]);
        assert!(scan_rtti(&pe, &data).is_empty());
    }
}
