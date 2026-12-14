//! SD additional-app builders.
//!
//! Scope note: this module implements one device family's
//! SD additional-app folder format (the layout its shell
//! scans for). It is a library helper only — no CLI subcommand
//! reaches it and the analyze/infer/generate pipeline does not
//! depend on it — so other devices simply do not use it. The
//! screen size is a caller parameter, never a baked-in model
//! property.
//!
//! An additional app on SD is a folder containing four files:
//!
//! ```text
//! AppMain.exe   the application (any CE PE; see the gate below)
//! AppMain.cfg   display-size conditions only — NOT a model gate
//! index.din     list display only (the launch path never opens it)
//! AppMain.blr   the 1024-byte companion the wceprj gate verifies
//! ```
//!
//! The gate (the wceprj.exe gate function in the analysed image's
//! wceprj.exe, a version-specific documentation reference, NOT
//! used at runtime) computes from the exe: `size`, `head_sum` =
//! 16-bit byte sum of the first min(size, 0x1000) bytes, `sb` =
//! 32-bit byte sum of a zero-padded 0x400 window around the entry
//! point, `r8` = 32-bit byte sum of a zero-padded 0x400 window at
//! the .pdata raw offset; [`build_blr`] synthesises the companion
//! the gate accepts and [`verify_blr`] re-implements every gate
//! check offline.
//!
//! `AppMain.cfg` holds (width, height) u16 pairs terminated by
//! (0xFFFF, 0xFFFF); the display condition is satisfied by a pair
//! with width >= the device screen width and height >= the device
//! screen height.  The screen size is a caller parameter — the
//! image carries no screen record, so there is no default:
//! callers pass the target device's screen explicitly (see
//! [`build_app_folder`]'s `screen` parameter).
//!
//! `index.din` is display-only; the shell's scan reads its first
//! 0x206 bytes when building list entries.  The old probe apps used
//! an empty index.din successfully, so an empty file is the
//! builder's default (matching proven practice).
//!
//! [`make_sdimg`] builds a 256 MiB FAT image with mtools
//! (mformat/mcopy), the same shape the old sandbox used for its
//! sd.img test images.
//!
//! Ported from `sdk/sdapp.py` (itself a clean re-implementation of
//! the documented format; `sdk/blr_build.py` was the earlier
//! duplicate of the gate half).

use std::path::{Path, PathBuf};

pub const BLR_SIZE: usize = 0x400;

fn u16le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

/// (entry-point file offset, .pdata raw offset) via the PE parser
/// the gate uses: MZ, PE\0\0, SizeOfOptionalHeader == 0xE0,
/// optional-header magic 0x10B, NumberOfRvaAndSizes == 0x10.
fn pe_sections(exe: &[u8]) -> Result<(usize, usize), String> {
    if !exe.starts_with(b"MZ") {
        return Err("not a PE file (missing MZ)".into());
    }
    let lf = u32le(exe, 0x3C) as usize;
    if exe.len() < lf + 4 || &exe[lf..lf + 4] != b"PE\0\0" {
        return Err("not a PE file (missing PE signature)".into());
    }
    let nsec = u16le(exe, lf + 6) as usize;
    let optsz = u16le(exe, lf + 20) as usize;
    let opt = lf + 24;
    if optsz != 0xE0 || u16le(exe, opt) != 0x10B {
        return Err("gate requires PE32 with 0xE0 optional header".into());
    }
    if u32le(exe, opt + 92) != 0x10 {
        return Err("gate requires NumberOfRvaAndSizes == 0x10".into());
    }
    let entry_rva = u32le(exe, opt + 16);
    let mut entry_off: Option<usize> = None;
    let mut pdata_raw = 0usize;
    for i in 0..nsec {
        let o = opt + optsz + i * 40;
        let name_bytes = &exe[o..o + 8];
        let end = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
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
        let vsz = u32le(exe, o + 8);
        let va = u32le(exe, o + 12);
        let _rsz = u32le(exe, o + 16);
        let rptr = u32le(exe, o + 20);
        if name == ".pdata" {
            pdata_raw = rptr as usize;
        }
        if va <= entry_rva && entry_rva < va + vsz {
            entry_off = Some((rptr + (entry_rva - va)) as usize);
        }
    }
    match entry_off {
        Some(off) => Ok((off, pdata_raw)),
        None => Err("entry point not inside any section".into()),
    }
}

/// 32-bit byte sum of a zero-filled 0x400 buffer over file offsets
/// [off, off+0x400); bytes before the start of the file stay zero.
fn sum32_window(exe: &[u8], off: i64) -> u32 {
    let mut buf = [0u8; 0x400];
    let start = off.max(0) as usize;
    let end = ((off + 0x400).max(0) as usize).min(exe.len());
    if start < end {
        let dst = (start as i64 - off) as usize;
        buf[dst..dst + (end - start)].copy_from_slice(&exe[start..end]);
    }
    buf.iter().map(|b| *b as u32).sum::<u32>() & 0xFFFF_FFFF
}

/// Derived gate inputs for an exe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateInputs {
    pub size: usize,
    pub head_sum: u32,
    pub entry_off: usize,
    pub pdata_raw: usize,
    pub sb: u32,
    pub r8: u32,
}

pub fn gate_inputs(exe: &[u8]) -> Result<GateInputs, String> {
    let size = exe.len();
    let head_sum: u32 = exe[..size.min(0x1000)]
        .iter()
        .map(|b| *b as u32)
        .sum::<u32>()
        & 0xFFFF;
    let (entry_off, pdata_raw) = pe_sections(exe)?;
    let sb = sum32_window(exe, entry_off as i64 - 0x200);
    let r8 = sum32_window(exe, pdata_raw as i64);
    Ok(GateInputs {
        size,
        head_sum,
        entry_off,
        pdata_raw,
        sb,
        r8,
    })
}

/// Synthesise the 0x400-byte AppMain.blr companion for `exe`.
pub fn build_blr(exe: &[u8]) -> Result<Vec<u8>, String> {
    let g = gate_inputs(exe)?;
    let (size, head_sum, sb, r8) = (g.size as u32, g.head_sum, g.sb, g.r8);
    let mut blr = vec![0u8; BLR_SIZE];
    blr[0x000..0x002]
        .copy_from_slice(&(((size ^ head_sum) & 0xFFFF) as u16).to_le_bytes());
    let base = [0u8; 4]; // [0x10..0x13] free-choice base bytes (0,0,0,0)
    blr[0x10..0x14].copy_from_slice(&base);
    blr[0x3C] = base[0].wrapping_add(0x1F);
    blr[0x6B] = base[1].wrapping_add(0x33);
    blr[0x3F0] = base[2].wrapping_add(0x47);
    blr[0x3F1] = base[3].wrapping_add(0x5B);
    let v = (head_sum ^ (size >> 1)) & 0xFFFF;
    let nv = 0xFFFF - v;
    let szb = size.to_be_bytes(); // size scattered big-endian
    blr[0x100] = szb[0];
    blr[0x102] = szb[1];
    blr[0x104] = szb[2];
    blr[0x106] = szb[3];
    blr[0x101] = (v & 0xFF) as u8;
    blr[0x105] = ((v >> 8) & 0xFF) as u8;
    blr[0x103] = (nv & 0xFF) as u8;
    blr[0x107] = ((nv >> 8) & 0xFF) as u8;
    blr[0x200..0x200 + 11].copy_from_slice(b"APPMAIN.EXE");
    for (off, val) in [
        (0x249usize, sb >> 24),
        (0x256, sb >> 16),
        (0x258, sb >> 8),
        (0x265, sb),
    ] {
        blr[off] = (val & 0xFF) as u8;
    }
    for (off, val) in [
        (0x295usize, r8 >> 24),
        (0x2A2, r8 >> 16),
        (0x2B1, r8 >> 8),
        (0x2B4, r8),
    ] {
        blr[off] = (val & 0xFF) as u8;
    }
    blr[0x3FE] = 0xAA;
    blr[0x3FF] = 0x55;
    // Sum pair is self-consistent by construction: the four pair
    // bytes always contribute exactly 0x1FE to the total.
    let t: u32 = blr.iter().map(|b| *b as u32).sum::<u32>() & 0xFFFF;
    // pair bytes are still zero here
    let s = (t + 0x1FE) & 0xFFFF;
    blr[0x3FA..0x3FC].copy_from_slice(&(s as u16).to_le_bytes());
    blr[0x3FC..0x3FE]
        .copy_from_slice(&((0xFFFF - s) as u16).to_le_bytes());
    Ok(blr)
}

/// Offline re-implementation of every .blr check in the gate.
pub fn verify_blr(exe: &[u8], blr: &[u8]) -> Result<bool, String> {
    let g = gate_inputs(exe)?;
    let (size, head_sum, sb, r8) = (g.size as u32, g.head_sum, g.sb, g.r8);
    if blr.len() != BLR_SIZE {
        return Err("blr must be exactly 0x400 bytes".into());
    }
    if blr[0x3FE] != 0xAA || blr[0x3FF] != 0x55 {
        return Err("blr magic mismatch".into());
    }
    let s: u32 = blr.iter().map(|b| *b as u32).sum::<u32>() & 0xFFFF;
    if u16le(blr, 0x3FA) as u32 != s {
        return Err("blr sum mismatch".into());
    }
    if u16le(blr, 0x3FC) as u32 != (0xFFFF - s) & 0xFFFF {
        return Err("blr complement-sum mismatch".into());
    }
    if u16le(blr, 0x000) as u32 != (size ^ head_sum) & 0xFFFF {
        return Err("blr check0 mismatch".into());
    }
    let v = (head_sum ^ (size >> 1)) & 0xFFFF;
    if (blr[0x101] as u32 | ((blr[0x105] as u32) << 8)) != v {
        return Err("blr v mismatch".into());
    }
    if (blr[0x103] as u32 | ((blr[0x107] as u32) << 8)) != (0xFFFF - v) & 0xFFFF
    {
        return Err("blr ~v mismatch".into());
    }
    if (blr[0x106] as u32
        | ((blr[0x104] as u32) << 8)
        | ((blr[0x102] as u32) << 16)
        | ((blr[0x100] as u32) << 24))
        != size
    {
        return Err("blr size mismatch".into());
    }
    let mut want_name = b"APPMAIN.EXE".to_vec();
    want_name.extend_from_slice(&[0u8; 5]);
    if blr[0x200..0x200 + 16] != want_name[..] {
        return Err("blr name mismatch".into());
    }
    if blr[0x3C] != blr[0x10].wrapping_add(0x1F) {
        return Err("blr echo b0 mismatch".into());
    }
    if blr[0x6B] != blr[0x11].wrapping_add(0x33) {
        return Err("blr echo b1 mismatch".into());
    }
    if blr[0x3F0] != blr[0x12].wrapping_add(0x47) {
        return Err("blr echo b2 mismatch".into());
    }
    if blr[0x3F1] != blr[0x13].wrapping_add(0x5B) {
        return Err("blr echo b3 mismatch".into());
    }
    if (blr[0x265] as u32
        | ((blr[0x258] as u32) << 8)
        | ((blr[0x256] as u32) << 16)
        | ((blr[0x249] as u32) << 24))
        != sb
    {
        return Err("blr sb mismatch".into());
    }
    if (blr[0x2B4] as u32
        | ((blr[0x2B1] as u32) << 8)
        | ((blr[0x2A2] as u32) << 16)
        | ((blr[0x295] as u32) << 24))
        != r8
    {
        return Err("blr r8 mismatch".into());
    }
    Ok(true)
}

/// AppMain.cfg: (width, height) pairs, terminated by (FFFF, FFFF).
///
/// Both dimensions are caller parameters: the image carries no
/// screen record, so there is no default screen size.
pub fn build_cfg(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    for v in [width, height, 0xFFFF, 0xFFFF] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// index.din is display-only (the launch path never opens it);
/// the old probe apps used an empty file successfully.
pub fn build_index_din() -> Vec<u8> {
    Vec::new()
}

/// Write AppMain.exe/.cfg/index.din/.blr into `folder`.
///
/// `screen` is the target device's (width, height) for
/// AppMain.cfg; it is required — the image carries no screen
/// record, so there is no default screen size.
pub fn build_app_folder(
    exe_bytes: &[u8],
    folder: &Path,
    screen: (u16, u16),
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    std::fs::write(folder.join("AppMain.exe"), exe_bytes)
        .map_err(|e| e.to_string())?;
    std::fs::write(
        folder.join("AppMain.cfg"),
        build_cfg(screen.0, screen.1),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(folder.join("index.din"), build_index_din())
        .map_err(|e| e.to_string())?;
    std::fs::write(folder.join("AppMain.blr"), build_blr(exe_bytes)?)
        .map_err(|e| e.to_string())?;
    Ok(folder.to_path_buf())
}

/// Build a FAT sd.img containing one additional-app folder.
///
/// The folder goes under `\\アプリ\\` on the card — the layout the
/// Brain shell expects (the old probe images used
/// `\\アプリ\\<App>\\` and the shell lists the app under
/// 追加アプリ/動画 from there).  A folder copied to the card root is
/// found by the shell only as book content, never as an app.
///
/// Uses mtools (mformat/mmd/mcopy).  The image is 256 MiB, matching
/// the old sandbox's sd.img shape.  mtools MUST run with a UTF-8
/// locale (LC_ALL=C.UTF-8): under the POSIX locale it mangles the
/// Japanese アプリ long filename into mojibake the shell does not
/// recognise.
pub fn make_sdimg(
    app_folder: &Path,
    sdimg_path: &Path,
    size_mb: u64,
    label: &str,
) -> Result<PathBuf, String> {
    if sdimg_path.exists() {
        std::fs::remove_file(sdimg_path).map_err(|e| e.to_string())?;
    }
    {
        let f = std::fs::File::create(sdimg_path).map_err(|e| e.to_string())?;
        f.set_len(size_mb * 1024 * 1024)
            .map_err(|e| e.to_string())?;
    }
    let sdimg = sdimg_path.to_string_lossy().into_owned();
    let run = |prog: &str, args: &[&str]| -> Result<(), String> {
        let output = std::process::Command::new(prog)
            .args(args)
            .env("LC_ALL", "C.UTF-8")
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{prog} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    };
    run("mformat", &["-i", &sdimg, "-F", "-v", label, "::"])?;
    run("mmd", &["-i", &sdimg, "::/アプリ"])?;
    run(
        "mcopy",
        &[
            "-i",
            &sdimg,
            "-s",
            &app_folder.to_string_lossy(),
            "::/アプリ/",
        ],
    )?;
    Ok(sdimg_path.to_path_buf())
}
