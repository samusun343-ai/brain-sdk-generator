use wince_core::arm::{base_mnemonic, decode_arm, Class};
use wince_core::pdata::parse_pdata;
use wince_core::pe::{machine_name, parse_pe};
use wince_core::thumb::decode_thumb;

#[test]
fn arm_mnemonics_match_capstone_forms() {
    let cases: &[(u32, &str)] = &[
        (0xe92d4030, "push"),
        (0x092d4030, "pusheq"),
        (0xe8bd4030, "pop"),
        (0xe49d4004, "pop"), // ldr r4, [sp], #4
        (0xe92d0001, "stmdb"),
        (0xe1a01803, "lsl"),
        (0xe1a00060, "rrx"),
        (0xe1b00001, "movs"),
        (0x41b00001, "movsmi"),
        (0xeb000000, "bl"),
        (0xe12fff1e, "bx"),
        (0xe12fff3e, "blx"),
        (0xe59f0000, "ldr"),
        (0xe5d10000, "ldrb"),
        (0xe4f10000, "ldrbt"),
        (0xe1d000b0, "ldrh"),
        (0xe1c000d0, "ldrd"),
        (0xe0000091, "mul"),
        (0xe0200091, "mla"),
        (0xe0600091, "mls"),
        (0xe0400091, "umaal"),
        (0xe0800091, "umull"),
        (0xe0c00091, "smull"),
        (0xe1000090, "swp"),
        (0xef000000, "svc"),
        (0xe16f0f10, "clz"),
        (0xe10f0000, "mrs"),
        (0xe129f000, "msr"),
        (0xe320f000, "nop"),
        (0xe3070000, "movw"),
        (0xe3407000, "movt"),
        (0xec400000, "mcrr"),
        (0xee160f10, "mrc"),
        (0xf57ff04f, "dmb"),
    ];
    for (word, want) in cases {
        assert_eq!(decode_arm(*word, 0x10000).mnemonic, *want, "{word:#010x}");
    }
}

#[test]
fn arm_branch_target_and_operands() {
    let bl = decode_arm(0xeb000000, 0x10000);
    assert_eq!(bl.class, Class::Branch);
    assert_eq!(bl.branch_target, Some(0x10008));
    let push = decode_arm(0xe92d4030, 0);
    assert_eq!(push.reglist, 0x4030);
    assert_eq!(push.rn, Some(13));
    let ldr = decode_arm(0xe5910004, 0);
    assert_eq!(ldr.rd, Some(0));
    assert_eq!(ldr.rn, Some(1));
    assert_eq!(ldr.imm, Some(4));
    assert!(ldr.is_load);
}

#[test]
fn base_mnemonic_strips_like_python() {
    assert_eq!(base_mnemonic("moveq"), "mov");
    assert_eq!(base_mnemonic("bleq"), "bl");
    assert_eq!(base_mnemonic("adcsmi"), "adcsmi"); // not a base op
    assert_eq!(base_mnemonic("push"), "push");
}

#[test]
fn thumb_basics() {
    assert_eq!(decode_thumb(0xb510, 0).mnemonic, "push");
    assert_eq!(decode_thumb(0xbd10, 0).mnemonic, "pop");
    assert_eq!(decode_thumb(0x4770, 0).mnemonic, "bx");
    assert_eq!(decode_thumb(0x2001, 0).mnemonic, "movs");
    assert_eq!(decode_thumb(0xe7fe, 0).mnemonic, "b");
    assert_eq!(decode_thumb(0xd0fe, 0).mnemonic, "beq");
}

/// Build a minimal PE32 with one section, an export table with a
/// hole, an ordinal import and a .pdata directory, then check the
/// parser + pdata reader against the Python semantics.
fn synthetic_pe() -> Vec<u8> {
    let mut data = vec![0u8; 0x600];
    data[0] = b'M';
    data[1] = b'Z';
    let pe_off = 0x80usize;
    data[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    data[coff..coff + 2].copy_from_slice(&0x01C2u16.to_le_bytes()); // THUMB
    data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    data[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes()); // opt size
    let opt = coff + 20;
    data[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry
    data[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes()); // base
    data[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    let dd = opt + 96;
    // export dir at RVA 0x1100 size 0x100, import 0x1200, exception 0x1300
    for (i, (rva, size)) in [(0x1100u32, 0x100u32), (0x1200, 0x40), (0, 0), (0x1300, 16)]
        .iter()
        .enumerate()
    {
        data[dd + 8 * i..dd + 8 * i + 4].copy_from_slice(&rva.to_le_bytes());
        data[dd + 8 * i + 4..dd + 8 * i + 8].copy_from_slice(&size.to_le_bytes());
    }
    let sec = opt + 224;
    data[sec..sec + 5].copy_from_slice(b".text");
    data[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes()); // vsize
    data[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // vaddr
    data[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes()); // raw size
    data[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw off
                                                                       // section content at file 0x200 = RVA 0x1000
    let s = 0x200usize;
    let put32 = |data: &mut Vec<u8>, rva: usize, v: u32| {
        let off = s + (rva - 0x1000);
        data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    // export directory at 0x1100
    put32(&mut data, 0x1100 + 12, 0x1180); // dll name RVA
    put32(&mut data, 0x1100 + 16, 10); // base
    put32(&mut data, 0x1100 + 20, 3); // n_funcs (middle is a hole)
    put32(&mut data, 0x1100 + 24, 1); // n_names
    put32(&mut data, 0x1100 + 28, 0x1140); // EAT
    put32(&mut data, 0x1100 + 32, 0x1150); // ENPT
    put32(&mut data, 0x1100 + 36, 0x1160); // EOT
    put32(&mut data, 0x1140, 0x1010);
    put32(&mut data, 0x1144, 0); // hole
    put32(&mut data, 0x1148, 0x1020);
    put32(&mut data, 0x1150, 0x1190); // name RVA
    data[s + 0x160..s + 0x162].copy_from_slice(&2u16.to_le_bytes()); // ordinal idx 2
    data[s + 0x180..s + 0x189].copy_from_slice(b"test.dll\0");
    data[s + 0x190..s + 0x195].copy_from_slice(b"Func\0");
    // import descriptor at 0x1200: ILT 0x1220, dll name 0x1240
    put32(&mut data, 0x1200, 0x1220);
    put32(&mut data, 0x1200 + 12, 0x1240);
    put32(&mut data, 0x1220, 0x8000_002A); // ordinal 42
    put32(&mut data, 0x1224, 0x1260); // hint/name
    put32(&mut data, 0x1228, 0);
    data[s + 0x240..s + 0x248].copy_from_slice(b"dep.dll\0");
    data[s + 0x262..s + 0x266].copy_from_slice(b"Imp\0");
    // pdata at 0x1300: two entries, second garbage prologue
    put32(&mut data, 0x1300, 0x1000_1010); // begin VA
    put32(&mut data, 0x1304, (1 << 30) | (8 << 8) | 2); // ARM, len 8, prolog 2
    put32(&mut data, 0x1308, 0x1000_1020);
    put32(&mut data, 0x130C, (1 << 30) | (8 << 8) | 200); // implausible
    data
}

#[test]
fn pe_and_pdata_synthetic() {
    let data = synthetic_pe();
    let pe = parse_pe(&data).unwrap();
    assert_eq!(machine_name(pe.machine), "IMAGE_FILE_MACHINE_THUMB");
    assert_eq!(pe.export_count(), 2); // hole excluded
    assert_eq!(pe.exports[0].ordinal, 10);
    assert_eq!(pe.exports[0].name, None);
    assert_eq!(pe.exports[1].ordinal, 12);
    assert_eq!(pe.exports[1].name.as_deref(), Some("Func"));
    assert_eq!(pe.imports.len(), 2);
    assert_eq!(pe.imports[0].ordinal, Some(42));
    assert_eq!(pe.imports[1].name.as_deref(), Some("Imp"));
    let pd = parse_pdata(&pe, &data);
    assert_eq!(pd.n_raw, 2);
    assert_eq!(pd.n_invalid, 1);
    assert_eq!(pd.entries.len(), 1);
    assert_eq!(pd.entries[0].start_rva, 0x1010);
    assert_eq!(pd.entries[0].end_rva, 0x1010 + 32);
    assert!(pd.enclosing(0x1014).is_some());
    assert!(pd.enclosing(0x2000).is_none());
    assert_eq!(pd.scan_bounds(0x1010, 0x9999), (0x1030, false));
    assert_eq!(pd.scan_bounds(0x5555, 0x9999), (0x9999, false));
}

#[test]
fn pe_rejects_non_pe() {
    assert!(parse_pe(b"hello world, not a pe file at all......").is_err());
    assert!(parse_pe(&[]).is_err());
}

#[test]
fn trap_derive_abstains_without_modules() {
    let drv = wince_core::trap::derive_trap_dispatch(&[]);
    assert!(!drv.applied);
    assert_eq!(drv.reason.as_deref(), Some("no modules parsed"));
}
