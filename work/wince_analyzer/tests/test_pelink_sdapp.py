"""Tests for sdk/pelink.py + sdk/sdapp.py (synthetic fixtures only).

Compiles a tiny synthetic C file with clang-18, links it with
pelink against a SYNTHETIC coredll.def (synthetic ordinals — the
linker reads ordinals from the def at runtime), re-parses the
output PE, and round-trips a .blr through build/verify.
"""

import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.pe import parse_pe  # noqa: E402
from wince_analyzer.sdk.pelink import link, load_def_ordinals  # noqa: E402
from wince_analyzer.formats.fat import FatVolume  # noqa: E402
from wince_analyzer.sdk.sdapp import (  # noqa: E402
    build_app_folder,
    build_blr,
    build_cfg,
    make_sdimg,
    verify_blr,
)

CLANG = "clang-18"

SRC = r"""
typedef unsigned int DWORD;
typedef void *HANDLE;
extern DWORD GetTickCount(void);
extern void Sleep(DWORD ms);
int WinMain(void *hInstance, void *hPrev, unsigned short *cmd, int nShow) {
    DWORD t = GetTickCount();
    if (t == 0) Sleep(1);
    return (int)t;
}
"""


class TestPelinkSdapp(unittest.TestCase):
    def test_link_and_blr_roundtrip(self):
        if shutil.which(CLANG) is None:
            self.skipTest("clang-18 not available")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "test.c").write_text(SRC)
            obj = td / "test.o"
            r = subprocess.run(
                [CLANG, "--target=armv5te-none-eabi", "-march=armv5te",
                 "-mfloat-abi=soft", "-ffreestanding", "-fshort-wchar",
                 "-marm", "-c", str(td / "test.c"), "-o", str(obj)],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            defs = td / "def"
            defs.mkdir()
            (defs / "coredll.def").write_text(
                "LIBRARY coredll\nEXPORTS\n"
                "GetTickCount @535\nSleep @496\n")
            self.assertEqual(
                load_def_ordinals(str(defs / "coredll.def")),
                {"GetTickCount": 535, "Sleep": 496})
            out = td / "AppMain.exe"
            info = link(str(obj), str(out), def_dir=str(defs))
            self.assertEqual(info["entry_sym"], "WinMain")
            pe = parse_pe(out.read_bytes())
            self.assertEqual(pe.machine, 0x1C2)
            self.assertEqual(pe.subsystem, 9)
            # The linked PE imports by ORDINAL (WinCE style), not by name.
            imp_ords = sorted(i.ordinal for i in pe.imports
                              if i.ordinal is not None)
            self.assertEqual(imp_ords, [496, 535])
            self.assertTrue(all(i.dll == "COREDLL.dll"
                                for i in pe.imports))
            # .blr round-trip against the linked exe.
            exe = out.read_bytes()
            blr = build_blr(exe)
            self.assertEqual(len(blr), 0x400)
            self.assertTrue(verify_blr(exe, blr))
            # Tampering with the exe must break the .blr.
            tampered = bytearray(exe)
            tampered[0x500] ^= 0xFF
            with self.assertRaises(ValueError):
                verify_blr(bytes(tampered), blr)
            # cfg + app folder.
            self.assertEqual(build_cfg(), struct.pack("<HHHH", 800, 480,
                                                     0xFFFF, 0xFFFF))
            folder = build_app_folder(exe, td / "KitTest")
            for name in ("AppMain.exe", "AppMain.cfg", "index.din",
                         "AppMain.blr"):
                self.assertTrue((folder / name).exists(), name)
            # sd.img: the folder must land under \アプリ\, with the
            # Japanese long name intact (POSIX-locale mtools mangles
            # it; the shell then lists the app as book content only).
            img = make_sdimg(folder, td / "sd.img")
            self.assertTrue(img.exists())
            vol = FatVolume(str(img))
            paths = [e.path for e in vol.walk()]
            self.assertIn("\\アプリ\\KitTest\\AppMain.exe", paths)
            self.assertIn("\\アプリ\\KitTest\\AppMain.blr", paths)
            self.assertNotIn("\\KitTest\\AppMain.exe", paths)

    def test_link_rejects_unknown_import(self):
        if shutil.which(CLANG) is None:
            self.skipTest("clang-18 not available")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "test.c").write_text(SRC)
            obj = td / "test.o"
            r = subprocess.run(
                [CLANG, "--target=armv5te-none-eabi", "-march=armv5te",
                 "-mfloat-abi=soft", "-ffreestanding", "-fshort-wchar",
                 "-marm", "-c", str(td / "test.c"), "-o", str(obj)],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            defs = td / "def"
            defs.mkdir()
            (defs / "coredll.def").write_text(
                "LIBRARY coredll\nEXPORTS\nGetTickCount @535\n")
            with self.assertRaises(ValueError):
                link(str(obj), str(td / "AppMain.exe"), def_dir=str(defs))


def _import_descriptors(exe: bytes):
    """Raw (OFT, FT, name) triples of a PE's import descriptors.

    Minimal struct parse (descriptor table from data directory entry 1),
    used to check .idata alignment without depending on parse_pe's
    Import view (which does not expose OFT/FT RVAs).
    """
    (pe_off,) = struct.unpack_from("<I", exe, 0x3C)
    (nsec,) = struct.unpack_from("<H", exe, pe_off + 6)
    opt = pe_off + 24
    (imp_rva,) = struct.unpack_from("<I", exe, opt + 96 + 8)
    secs = []
    so = opt + 224
    for i in range(nsec):
        _nm, vs, va, rs, rp = struct.unpack_from(
            "<8sIIII", exe, so + i * 40)
        secs.append((va, max(vs, rs), rp))

    def rva2off(rva):
        for va, span, rp in secs:
            if va <= rva < va + span:
                return rp + (rva - va)
        raise ValueError(f"RVA {rva:#x} not in any section")

    out = []
    off = rva2off(imp_rva)
    while True:
        oft, _tds, _fwd, name, ft = struct.unpack_from("<IIIII", exe, off)
        if oft == 0 and name == 0 and ft == 0:
            break
        no = rva2off(name)
        z = exe.index(b"\0", no)
        out.append((exe[no:z].decode(), oft, ft))
        off += 20
    return out


class TestPelinkIdataAlignment(unittest.TestCase):
    """Round 6-F regression: every import descriptor's OFT/FT must be
    4-byte aligned. pelink used to pad each DLL-name group to a 2-byte
    boundary only, so a DLL whose name+NUL is odd-length (12-char
    name, e.g. commctrl.dll / oleaut32.dll / SharpLib.dll) left the
    NEXT group's ILT/IAT at RVA % 4 == 2. The CE loader reads ILT
    entries with DWORD loads (resolver coredll+0x289b4); on the Brain
    (alignment checking on) that faults with a Data Abort at load,
    killing the process before WinMain (Round-5 bisection: B1/B4/B8/
    test3 crash, B3/B5/B6/B7/B9 pass)."""

    SRC_MULTI = r"""
typedef unsigned int DWORD;
extern DWORD GetTickCount(void);
extern DWORD DPA_Create(void);
extern DWORD StrCmpW(void);
int WinMain(void *hInstance, void *hPrev, unsigned short *cmd, int nShow) {
    return (int)(GetTickCount() + DPA_Create() + StrCmpW());
}
"""

    def test_nonfinal_12char_dll_keeps_next_oft_ft_aligned(self):
        if shutil.which(CLANG) is None:
            self.skipTest("clang-18 not available")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "test.c").write_text(self.SRC_MULTI)
            obj = td / "test.o"
            r = subprocess.run(
                [CLANG, "--target=armv5te-none-eabi", "-march=armv5te",
                 "-mfloat-abi=soft", "-ffreestanding", "-fshort-wchar",
                 "-marm", "-c", str(td / "test.c"), "-o", str(obj)],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            defs = td / "def"
            defs.mkdir()
            (defs / "coredll.def").write_text(
                "LIBRARY coredll\nEXPORTS\nGetTickCount @535\n")
            # 12-char DLL name (name+NUL = 13, odd): the trigger shape.
            (defs / "commctrl.def").write_text(
                "LIBRARY commctrl\nEXPORTS\nDPA_Create @50\n")
            (defs / "shlwapi.def").write_text(
                "LIBRARY shlwapi\nEXPORTS\nStrCmpW @70\n")
            out = td / "AppMain.exe"
            link(str(obj), str(out), def_dir=str(defs))
            descs = _import_descriptors(out.read_bytes())
            # pelink order: COREDLL first, then alphabetical, so
            # commctrl.dll is NON-FINAL (shlwapi follows it) -- the
            # exact shape that crashed B1/B4/B8/test3.
            self.assertEqual([d for d, _, _ in descs],
                             ["COREDLL.dll", "commctrl.dll", "shlwapi.dll"])
            for dll, oft, ft in descs:
                self.assertEqual(oft % 4, 0, f"{dll} OFT {oft:#x} misaligned")
                self.assertEqual(ft % 4, 0, f"{dll} FT {ft:#x} misaligned")



if __name__ == "__main__":
    unittest.main()


class TestLoadDefOrdinalsRealNameNoname(unittest.TestCase):
    """Round 25: a NONAME line carrying a REAL name (ordinal-only
    export named by the forwarder table) is importable by that
    name; the Ordinal_N placeholder still is not."""

    def test_real_name_noname_included(self):
        import tempfile
        from pathlib import Path
        text = ("LIBRARY fpcrt\nEXPORTS\n"
                "_cabs @1000 NONAME\n"
                "Ordinal_960 @960 NONAME\n"
                "CreateFileW @168\n")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fpcrt.def"
            p.write_text(text)
            got = load_def_ordinals(str(p))
        self.assertEqual(got, {"_cabs": 1000, "CreateFileW": 168})
