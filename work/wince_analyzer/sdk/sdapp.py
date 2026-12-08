"""SD additional-app builders (DESIGN.md §9: sdk/sdapp.py).

Written FRESH in this sandbox from the documented format in the old
sandbox's ``work/repo-notes/blr_build.py`` + ``01-additional-apps-blr.md``
(the old sdimg.py / blr_gen.py / make_cfg.py were deleted; this is a
clean re-implementation of the documented spec, not a copy).

An additional app on SD is a folder containing four files::

    AppMain.exe   the application (any CE PE; see the gate below)
    AppMain.cfg   display-size conditions only — NOT a model gate
    index.din     list display only (the launch path never opens it)
    AppMain.blr   the 1024-byte companion the wceprj gate verifies

The gate (the wceprj.exe gate function — VA 0x12FE5C in the analysed
image's wceprj.exe, a version-specific documentation reference, NOT
used at runtime) computes from the exe:
``size``, ``head_sum`` = 16-bit byte sum of the first min(size, 0x1000)
bytes, ``sb`` = 32-bit byte sum of a zero-padded 0x400 window around
the entry point, ``r8`` = 32-bit byte sum of a zero-padded 0x400
window at the .pdata raw offset (0 if there is no .pdata).  There is
NO cryptographic signature anywhere — only byte sums and XORs of the
exe itself, so a valid .blr can be synthesised for any exe.  The
algorithm itself was derived from the analysed image's wceprj
version; a different wceprj version with a different gate would need
re-derivation (the VA above is the traceability pointer, not a
runtime input — no code in this module uses it).

``AppMain.cfg`` is a sequence of u16 LE (width, height) pairs
terminated by (0xFFFF, 0xFFFF); the display condition is satisfied
by a pair with width >= the device screen width and height >= the
device screen height.  ``build_cfg`` defaults to 800x480 — the
checked-in test device's screen — and callers targeting another
Brain model MUST pass that model's screen explicitly (see
``build_app_folder``'s ``screen`` parameter); the default is a
test-device convenience, not a claim about every Brain.

``index.din`` is display-only; the shell's scan reads its first
0x206 bytes when building list entries.  The old probe apps used an
empty index.din successfully, so an empty file is the builder's
default (matching proven practice).

``make_sdimg`` builds a 256 MiB FAT image with mtools (mformat/mcopy),
the same shape the old sandbox used for its sd.img test images.
"""

from __future__ import annotations

import os
import struct
import subprocess
from pathlib import Path

__all__ = [
    "gate_inputs",
    "build_blr",
    "verify_blr",
    "build_cfg",
    "build_index_din",
    "build_app_folder",
    "make_sdimg",
]

BLR_SIZE = 0x400


def _pe_sections(exe: bytes) -> tuple[int, int]:
    """(entry-point file offset, .pdata raw offset) via the PE parser
    the gate uses: MZ, PE\\0\\0, SizeOfOptionalHeader == 0xE0,
    optional-header magic 0x10B, NumberOfRvaAndSizes == 0x10."""
    if exe[:2] != b"MZ":
        raise ValueError("not a PE file (missing MZ)")
    lf = struct.unpack_from("<I", exe, 0x3C)[0]
    if exe[lf:lf + 4] != b"PE\0\0":
        raise ValueError("not a PE file (missing PE signature)")
    nsec = struct.unpack_from("<H", exe, lf + 6)[0]
    optsz = struct.unpack_from("<H", exe, lf + 20)[0]
    opt = lf + 24
    if optsz != 0xE0 or struct.unpack_from("<H", exe, opt)[0] != 0x10B:
        raise ValueError("gate requires PE32 with 0xE0 optional header")
    if struct.unpack_from("<I", exe, opt + 92)[0] != 0x10:
        raise ValueError("gate requires NumberOfRvaAndSizes == 0x10")
    entry_rva = struct.unpack_from("<I", exe, opt + 16)[0]
    entry_off = None
    pdata_raw = 0
    for i in range(nsec):
        o = opt + optsz + i * 40
        name = exe[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", exe, o + 8)
        if name == ".pdata":
            pdata_raw = rptr
        if va <= entry_rva < va + vsz:
            entry_off = rptr + (entry_rva - va)
    if entry_off is None:
        raise ValueError("entry point not inside any section")
    return entry_off, pdata_raw


def _sum32_window(exe: bytes, off: int) -> int:
    """32-bit byte sum of a zero-filled 0x400 buffer over file offsets
    [off, off+0x400); bytes before the start of the file stay zero."""
    buf = bytearray(0x400)
    start = max(off, 0)
    src = exe[start:off + 0x400]
    buf[start - off:start - off + len(src)] = src
    return sum(buf) & 0xFFFFFFFF


def gate_inputs(exe: bytes) -> dict:
    """Derived gate inputs for an exe: size, head_sum, entry_off,
    pdata_raw, sb, r8."""
    size = len(exe)
    head_sum = sum(exe[:min(size, 0x1000)]) & 0xFFFF
    entry_off, pdata_raw = _pe_sections(exe)
    sb = _sum32_window(exe, entry_off - 0x200)
    r8 = _sum32_window(exe, pdata_raw)
    return {"size": size, "head_sum": head_sum, "entry_off": entry_off,
            "pdata_raw": pdata_raw, "sb": sb, "r8": r8}


def build_blr(exe: bytes) -> bytes:
    """Synthesise the 0x400-byte AppMain.blr companion for ``exe``."""
    g = gate_inputs(exe)
    size, head_sum, sb, r8 = g["size"], g["head_sum"], g["sb"], g["r8"]
    blr = bytearray(BLR_SIZE)
    struct.pack_into("<H", blr, 0x000, (size ^ head_sum) & 0xFFFF)
    base = bytes(4)  # [0x10..0x13] free-choice base bytes (0,0,0,0)
    blr[0x10:0x14] = base
    blr[0x3C] = (base[0] + 0x1F) & 0xFF
    blr[0x6B] = (base[1] + 0x33) & 0xFF
    blr[0x3F0] = (base[2] + 0x47) & 0xFF
    blr[0x3F1] = (base[3] + 0x5B) & 0xFF
    v = (head_sum ^ (size >> 1)) & 0xFFFF
    nv = 0xFFFF - v
    szb = struct.pack(">I", size)  # size scattered big-endian
    blr[0x100] = szb[0]
    blr[0x102] = szb[1]
    blr[0x104] = szb[2]
    blr[0x106] = szb[3]
    blr[0x101] = v & 0xFF
    blr[0x105] = (v >> 8) & 0xFF
    blr[0x103] = nv & 0xFF
    blr[0x107] = (nv >> 8) & 0xFF
    blr[0x200:0x200 + 11] = b"APPMAIN.EXE"
    for off, val in ((0x249, sb >> 24), (0x256, sb >> 16),
                     (0x258, sb >> 8), (0x265, sb)):
        blr[off] = val & 0xFF
    for off, val in ((0x295, r8 >> 24), (0x2A2, r8 >> 16),
                     (0x2B1, r8 >> 8), (0x2B4, r8)):
        blr[off] = val & 0xFF
    blr[0x3FE] = 0xAA
    blr[0x3FF] = 0x55
    # Sum pair is self-consistent by construction: the four pair
    # bytes always contribute exactly 0x1FE to the total.
    t = sum(blr) & 0xFFFF  # pair bytes are still zero here
    s = (t + 0x1FE) & 0xFFFF
    struct.pack_into("<H", blr, 0x3FA, s)
    struct.pack_into("<H", blr, 0x3FC, 0xFFFF - s)
    return bytes(blr)


def verify_blr(exe: bytes, blr: bytes) -> bool:
    """Offline re-implementation of every .blr check in the gate."""
    g = gate_inputs(exe)
    size, head_sum, sb, r8 = g["size"], g["head_sum"], g["sb"], g["r8"]
    if len(blr) != BLR_SIZE:
        raise ValueError("blr must be exactly 0x400 bytes")
    if blr[0x3FE] != 0xAA or blr[0x3FF] != 0x55:
        raise ValueError("blr magic mismatch")
    s = sum(blr) & 0xFFFF
    if struct.unpack_from("<H", blr, 0x3FA)[0] != s:
        raise ValueError("blr sum mismatch")
    if struct.unpack_from("<H", blr, 0x3FC)[0] != (0xFFFF - s) & 0xFFFF:
        raise ValueError("blr complement-sum mismatch")
    if struct.unpack_from("<H", blr, 0x000)[0] != \
            (size ^ head_sum) & 0xFFFF:
        raise ValueError("blr check0 mismatch")
    v = (head_sum ^ (size >> 1)) & 0xFFFF
    if blr[0x101] | (blr[0x105] << 8) != v:
        raise ValueError("blr v mismatch")
    if blr[0x103] | (blr[0x107] << 8) != (0xFFFF - v) & 0xFFFF:
        raise ValueError("blr ~v mismatch")
    if (blr[0x106] | (blr[0x104] << 8) | (blr[0x102] << 16)
            | (blr[0x100] << 24)) != size:
        raise ValueError("blr size mismatch")
    if blr[0x200:0x200 + 16] != b"APPMAIN.EXE" + b"\0" * 5:
        raise ValueError("blr name mismatch")
    if blr[0x3C] != (blr[0x10] + 0x1F) & 0xFF:
        raise ValueError("blr echo b0 mismatch")
    if blr[0x6B] != (blr[0x11] + 0x33) & 0xFF:
        raise ValueError("blr echo b1 mismatch")
    if blr[0x3F0] != (blr[0x12] + 0x47) & 0xFF:
        raise ValueError("blr echo b2 mismatch")
    if blr[0x3F1] != (blr[0x13] + 0x5B) & 0xFF:
        raise ValueError("blr echo b3 mismatch")
    if (blr[0x265] | (blr[0x258] << 8) | (blr[0x256] << 16)
            | (blr[0x249] << 24)) != sb:
        raise ValueError("blr sb mismatch")
    if (blr[0x2B4] | (blr[0x2B1] << 8) | (blr[0x2A2] << 16)
            | (blr[0x295] << 24)) != r8:
        raise ValueError("blr r8 mismatch")
    return True


def build_cfg(width: int = 800, height: int = 480) -> bytes:
    """AppMain.cfg: (width, height) pairs, terminated by (FFFF, FFFF).

    The default 800x480 is the checked-in test device's screen;
    pass the target model's screen explicitly for another Brain.
    """
    return struct.pack("<HHHH", width, height, 0xFFFF, 0xFFFF)


def build_index_din() -> bytes:
    """index.din is display-only (the launch path never opens it);
    the old probe apps used an empty file successfully."""
    return b""


def build_app_folder(exe_bytes: bytes, folder: str | Path,
                     screen: tuple[int, int] = (800, 480)) -> Path:
    """Write AppMain.exe/.cfg/index.din/.blr into ``folder``.

    ``screen`` is the target device's (width, height) for
    AppMain.cfg; the default is the checked-in test device's
    screen — pass the target model's screen for another Brain.
    """
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "AppMain.exe").write_bytes(exe_bytes)
    (folder / "AppMain.cfg").write_bytes(build_cfg(*screen))
    (folder / "index.din").write_bytes(build_index_din())
    (folder / "AppMain.blr").write_bytes(build_blr(exe_bytes))
    return folder


def make_sdimg(app_folder: str | Path, sdimg_path: str | Path,
               size_mb: int = 256, label: str = "SD") -> Path:
    """Build a FAT sd.img containing one additional-app folder.

    The folder goes under ``\\アプリ\\`` on the card — the layout the
    Brain shell expects (the old probe images used
    ``\\アプリ\\<App>\\`` and the shell lists the app under
    追加アプリ/動画 from there).  A folder copied to the card root is
    found by the shell only as book content, never as an app.

    Uses mtools (mformat/mmd/mcopy).  The image is 256 MiB, matching
    the old sandbox's sd.img shape.  mtools MUST run with a UTF-8
    locale (LC_ALL=C.UTF-8): under the POSIX locale it mangles the
    Japanese アプリ long filename into mojibake the shell does not
    recognise.
    """
    app_folder = Path(app_folder)
    sdimg = Path(sdimg_path)
    if sdimg.exists():
        sdimg.unlink()
    with open(sdimg, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)
    env = dict(os.environ, LC_ALL="C.UTF-8")
    subprocess.run(["mformat", "-i", str(sdimg), "-F", "-v", label,
                    "::"], check=True, capture_output=True, text=True,
                   env=env)
    subprocess.run(["mmd", "-i", str(sdimg), "::/アプリ"],
                   check=True, capture_output=True, text=True, env=env)
    subprocess.run(["mcopy", "-i", str(sdimg), "-s",
                    str(app_folder), "::/アプリ/"], check=True,
                   capture_output=True, text=True, env=env)
    return sdimg
