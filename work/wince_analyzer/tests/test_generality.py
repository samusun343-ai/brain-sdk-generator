"""Generality-audit regression tests (v5 audit, 2026-12-05).

The tool must work on ANY Brain emmc.img, not just the checked-in
test image. These tests pin the audit's fixes with SYNTHETIC data
only — no device data:

- OS version / build / CPU name / screen in profile.txt and
  manifest.json are derived from the input image (or caller
  parameters), never hardcoded.
- Registry-hive presence is derived from the input image; the kit
  never claims "no hives found" for an image that has them.
- --inference has NO default: without an explicit file the kit is
  stub mode (all exports unknown), so one image's inference is
  never silently applied to another.
- The runtime tool source (wince_analyzer minus tests, plus the
  qemu-test build scripts) contains no instance-specific literals
  from the test image.
- The QEMU test app's reported counts come from the kit being
  tested (manifest.json), never from a hardcoded literal.
- The inference consumers' exclusion lists are parameters
  (--exclude), not baked-in (module, export) pairs.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import importlib.util

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "inference"))

from wince_analyzer.extract.model import ImageFile  # noqa: E402
from wince_analyzer.formats.pe import (  # noqa: E402
    PEFile, machine_name, parse_pe)
from wince_analyzer.sdk import generate as G  # noqa: E402
from wince_analyzer.sdk.generate import (  # noqa: E402
    AnalyzedImage, KitModule, _find_registry_hives, _modal_os_version,
    _registry_note, write_kit)

# rebuild-testapp.py has a hyphen in its name, so it cannot be
# imported normally; load it by path.
_RT_SPEC = importlib.util.spec_from_file_location(
    "rebuild_testapp",
    Path(__file__).resolve().parents[2] / "qemu-test"
    / "rebuild-testapp.py")
RT = importlib.util.module_from_spec(_RT_SPEC)
_RT_SPEC.loader.exec_module(RT)

import consume_ir  # noqa: E402
import consume_v4  # noqa: E402
import clean_return  # noqa: E402


def _synthetic_pe(subsystem_major=6, subsystem_minor=0,
                  image_major=0, image_minor=0,
                  machine=0x1C2) -> bytes:
    """Minimal PE32 with the optional-header version fields set."""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 0, 0, 0, 0, 224,
                     0x103)
    opt = 0x84 + 20
    struct.pack_into("<H", buf, opt, 0x10B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)    # entry RVA
    struct.pack_into("<I", buf, opt + 28, 0x10000)   # image base
    struct.pack_into("<HHHHHH", buf, opt + 40,
                     4, 0, image_major, image_minor,
                     subsystem_major, subsystem_minor)
    struct.pack_into("<H", buf, opt + 68, 9)         # subsystem CE GUI
    struct.pack_into("<I", buf, opt + 92, 16)        # NumberOfRvaAndSizes
    return bytes(buf)


def _pe_file(subsystem_major=6, subsystem_minor=0,
             image_major=0, image_minor=0) -> PEFile:
    return parse_pe(_synthetic_pe(subsystem_major, subsystem_minor,
                                  image_major, image_minor))


def _kit_module(name, pe):
    return KitModule(name=name, path=f"\\Windows\\{name}",
                     pe_bytes=b"", origin="rom-toc", pe=pe,
                     sha256="0" * 64)


def _analyzed_image(modules, os_version="6.0", os_build="0.0",
                    screen="unknown", registry_hives=(),
                    inference_file=None, inference_sha256=None):
    return AnalyzedImage(
        modules=modules, rom_files=[], image_sha256="a" * 64,
        image_size=1, image_kind="synthetic", cpu_type=0x1C2,
        load_base=0x80200000, ram_start=0x81E90000, ram_end=0x88000000,
        build_date=None, fat_files=[], fat_inventory_path=None,
        os_version=os_version, os_build=os_build, screen=screen,
        inference_file=inference_file,
        inference_sha256=inference_sha256,
        registry_hives=list(registry_hives))


class TestMachineName(unittest.TestCase):
    def test_known_machines(self):
        self.assertEqual(machine_name(0x01C2),
                         "IMAGE_FILE_MACHINE_THUMB")
        self.assertEqual(machine_name(0x01C0),
                         "IMAGE_FILE_MACHINE_ARM")
        self.assertEqual(machine_name(0x014C),
                         "IMAGE_FILE_MACHINE_I386")

    def test_unknown_machine_is_hex(self):
        self.assertEqual(machine_name(0x9999), "0x9999")


class TestPeVersionFields(unittest.TestCase):
    def test_subsystem_and_image_versions_parsed(self):
        pe = _pe_file(subsystem_major=6, subsystem_minor=0,
                      image_major=0, image_minor=0)
        self.assertEqual((pe.subsystem_major, pe.subsystem_minor),
                         (6, 0))
        self.assertEqual((pe.image_major, pe.image_minor), (0, 0))

    def test_other_versions_parsed(self):
        pe = _pe_file(subsystem_major=5, subsystem_minor=2,
                      image_major=1, image_minor=3)
        self.assertEqual((pe.subsystem_major, pe.subsystem_minor),
                         (5, 2))
        self.assertEqual((pe.image_major, pe.image_minor), (1, 3))


class TestModalOsVersion(unittest.TestCase):
    def test_modal_wins(self):
        mods = [_kit_module("a.dll", _pe_file(6, 0)),
                _kit_module("b.dll", _pe_file(6, 0)),
                _kit_module("c.dll", _pe_file(5, 0))]
        self.assertEqual(_modal_os_version(mods), ("6.0", "0.0"))

    def test_empty_is_unknown(self):
        self.assertEqual(_modal_os_version([]), ("unknown", "unknown"))

    def test_module_without_pe_skipped(self):
        mods = [KitModule(name="x.dll", path="\\Windows\\x.dll",
                          pe_bytes=b"", origin="rom-toc", pe=None)]
        self.assertEqual(_modal_os_version(mods), ("unknown", "unknown"))


class TestRegistryHives(unittest.TestCase):
    def test_none_found(self):
        self.assertEqual(_find_registry_hives([], []), [])
        self.assertIn("No registry hives", _registry_note([]))

    def test_found_on_fat_and_rom(self):
        fat = [ImageFile(path="\\Windows\\system.hv", size=1),
               ImageFile(path="\\Windows\\coredll.dll", size=1)]
        rom = [{"name": "user.hv", "size": 1},
               {"name": "kernel.dll", "size": 1}]
        self.assertEqual(
            _find_registry_hives(fat, rom),
            ["\\Windows\\system.hv", "\\Windows\\user.hv"])
        note = _registry_note(["\\Windows\\system.hv"])
        self.assertIn("NOT parsed", note)
        self.assertIn("system.hv", note)


class TestWriteKitProfile(unittest.TestCase):
    def _write(self, ai):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "DevKit"
        write_kit(ai, out)
        return out

    def test_profile_derived_from_image(self):
        ai = _analyzed_image([_kit_module("synth.dll", _pe_file())])
        out = self._write(ai)
        profile = (out / "profile.txt").read_text()
        self.assertIn("OS 6.0 build 0.0 platform 3", profile)
        self.assertIn("PROCESSOR cpu_type 0x01C2 "
                      "(IMAGE_FILE_MACHINE_THUMB)", profile)
        self.assertIn("SCREEN unknown", profile)
        manifest = json.loads((out / "manifest.json").read_text())
        self.assertEqual(manifest["os"], "6.0")
        self.assertEqual(manifest["os_build"], "0.0")
        self.assertEqual(manifest["screen"], "unknown")
        self.assertIsNone(manifest["inference_file"])
        self.assertIsNone(manifest["inference_sha256"])
        self.assertIn("No registry hives",
                      (out / "registry.txt").read_text())
        self.assertIn("registry: PASS keys 0 values 0 "
                      "(no hives found in image)",
                      (out / "COVERAGE.txt").read_text())

    def test_other_os_version_and_screen(self):
        ai = _analyzed_image(
            [_kit_module("synth.dll", _pe_file(5, 2, 1, 0))],
            os_version="5.2", os_build="1.0", screen="800x480",
            inference_file="some-inference.json",
            inference_sha256="b" * 64,
            registry_hives=["\\Windows\\system.hv"])
        out = self._write(ai)
        profile = (out / "profile.txt").read_text()
        self.assertIn("OS 5.2 build 1.0 platform 3", profile)
        self.assertIn("SCREEN 800x480", profile)
        manifest = json.loads((out / "manifest.json").read_text())
        self.assertEqual(manifest["os"], "5.2")
        self.assertEqual(manifest["inference_file"],
                         "some-inference.json")
        self.assertEqual(manifest["inference_sha256"], "b" * 64)
        registry = (out / "registry.txt").read_text()
        self.assertIn("NOT parsed", registry)
        self.assertIn("system.hv", registry)
        self.assertIn("registry: PASS keys 0 values 0 "
                      "(1 hive(s) found, not parsed)",
                      (out / "COVERAGE.txt").read_text())


class TestConventionalHeaders(unittest.TestCase):
    """DESIGN.md §8.1: the generator emits the conventional WinCE
    SDK header names as part of normal kit generation (no shim
    step): windows.h (umbrella), winsock2.h (ws2 content),
    Shlwapi.h (shlwapi content under its documented casing).
    There are NO alias/shim headers: no ws2.h, no lowercase
    shlwapi.h. Synthetic modules only."""

    def _write(self, names):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "DevKit"
        write_kit(_analyzed_image(
            [_kit_module(n, _pe_file()) for n in names]), out)
        return out

    def test_ws2_header_is_winsock2(self):
        ws2 = KitModule(name="ws2.dll", path="\\Windows\\ws2.dll",
                        pe_bytes=b"", origin="rom-toc")
        self.assertEqual(ws2.header_name, "winsock2.h")
        self.assertEqual(ws2.def_name, "ws2.def")
        # The kernel twin is NOT renamed: no conventional header
        # for the kernel copy.
        kws2 = KitModule(name="k.ws2.dll",
                         path="\\Windows\\k.ws2.dll",
                         pe_bytes=b"", origin="rom-toc")
        self.assertEqual(kws2.header_name, "k.ws2.h")
        # Every other module keeps its module-derived name.
        self.assertEqual(
            KitModule(name="coredll.dll",
                      path="\\Windows\\coredll.dll",
                      pe_bytes=b"", origin="rom-toc").header_name,
            "coredll.h")

    def test_module_header_guard_follows_filename(self):
        from types import SimpleNamespace
        km = KitModule(name="ws2.dll", path="\\Windows\\ws2.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=0, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = []
        text = G._module_header(km, "hungarian")
        self.assertIn("#ifndef WINCE_WINSOCK2_H", text)
        self.assertIn("#define WINCE_WINSOCK2_H", text)
        self.assertNotIn("WINCE_WS2_H", text)

    def test_windows_h_text_includes_wince_h(self):
        text = G._windows_h_text()
        self.assertIn('#include "wince.h"', text)
        self.assertIn("#ifndef WINCE_WINDOWS_H", text)

    def test_no_alias_helper_or_table(self):
        # Round 12: the alias mechanism is gone, not just unused --
        # no _alias_h_text helper and no HEADER_CASE_ALIASES table
        # for a future change to resurrect by accident.
        self.assertFalse(hasattr(G, "_alias_h_text"))
        self.assertFalse(hasattr(G, "HEADER_CASE_ALIASES"))
        self.assertEqual(G.HEADER_NAME_OVERRIDES.get("shlwapi"),
                         "Shlwapi.h")
        self.assertEqual(G.HEADER_NAME_OVERRIDES.get("ws2"),
                         "winsock2.h")

    def test_write_kit_emits_conventional_headers(self):
        out = self._write(["coredll.dll", "ws2.dll", "shlwapi.dll"])
        inc = out / "include"
        # windows.h: the umbrella, includes wince.h.
        self.assertIn('#include "wince.h"',
                      (inc / "windows.h").read_text())
        # winsock2.h carries the ws2 content; there is no ws2.h.
        ws2_text = (inc / "winsock2.h").read_text()
        self.assertIn("ws2.dll -- generated by", ws2_text)
        self.assertIn("#ifndef WINCE_WINSOCK2_H", ws2_text)
        self.assertFalse((inc / "ws2.h").exists())
        # Shlwapi.h IS the shlwapi content header (documented
        # casing); there is no lowercase shlwapi.h and no alias.
        shlwapi_text = (inc / "Shlwapi.h").read_text()
        self.assertIn("shlwapi.dll -- generated by", shlwapi_text)
        self.assertIn("#ifndef WINCE_SHLWAPI_H", shlwapi_text)
        self.assertFalse((inc / "shlwapi.h").exists())
        # wince.h includes the canonical names only (the verifier's
        # exact-set check depends on this).
        wince = (inc / "wince.h").read_text()
        self.assertIn('#include "winsock2.h"', wince)
        self.assertIn('#include "Shlwapi.h"', wince)
        self.assertNotIn('#include "ws2.h"', wince)
        self.assertNotIn('#include "shlwapi.h"', wince)
        self.assertNotIn('#include "windows.h"', wince)
        # The manifest records the conventional header for ws2 and
        # shlwapi; the .def names stay module-derived.
        manifest = json.loads((out / "manifest.json").read_text())
        by_name = {m["name"]: m for m in manifest["modules"]}
        self.assertEqual(by_name["ws2.dll"]["header"], "winsock2.h")
        self.assertEqual(by_name["ws2.dll"]["def"], "ws2.def")
        self.assertEqual(by_name["shlwapi.dll"]["header"],
                         "Shlwapi.h")
        self.assertEqual(by_name["shlwapi.dll"]["def"],
                         "shlwapi.def")
        cov = (out / "COVERAGE.txt").read_text()
        self.assertIn(
            "header: PASS headers_written 3 module "
            "+ 1 conventional (windows.h)",
            cov)

    def test_no_alias_headers_when_module_absent(self):
        # No ws2 / shlwapi module in this image: windows.h is
        # still emitted (it is the umbrella, always), but neither
        # conventional content header nor any alias is.
        out = self._write(["coredll.dll"])
        inc = out / "include"
        self.assertTrue((inc / "windows.h").exists())
        self.assertFalse((inc / "winsock2.h").exists())
        self.assertFalse((inc / "ws2.h").exists())
        self.assertFalse((inc / "Shlwapi.h").exists())
        self.assertFalse((inc / "shlwapi.h").exists())
        cov = (out / "COVERAGE.txt").read_text()
        self.assertIn(
            "header: PASS headers_written 1 module "
            "+ 1 conventional (windows.h)",
            cov)


class TestNoHardcodedInstanceValues(unittest.TestCase):
    # Instance-specific literals from the checked-in test image.
    # Family-level knowledge (MBR types, ECEC, ARM machine values,
    # generic WinCE paths) is NOT in this list.
    FORBIDDEN = (
        "pw-aj2", "pw-sh6", "ed-aa2", "ed-sh6", "sharplib", "acfb",
        "7553", "7506", "1805", "7503", "4832a4eb",
        "1624073", "598031",
    )

    def test_runtime_tool_source_has_no_instance_literals(self):
        root = Path(__file__).resolve().parents[2]
        checked = []
        for base in (root / "wince_analyzer", root / "qemu-test"):
            for path in sorted(base.rglob("*")):
                if path.suffix not in (".py", ".c"):
                    continue
                if "tests" in path.parts or "__pycache__" in path.parts:
                    continue
                text = path.read_text(errors="replace").lower()
                checked.append(str(path))
                for bad in self.FORBIDDEN:
                    self.assertNotIn(
                        bad, text,
                        f"{path}: instance-specific literal {bad!r}")
        self.assertTrue(checked, "scan checked no files")


class TestKitTestCounts(unittest.TestCase):
    def _kit_dir(self, tmp, manifest=None, defs=None):
        kit = Path(tmp) / "DevKit"
        if manifest is not None:
            (kit).mkdir(parents=True)
            (kit / "manifest.json").write_text(json.dumps(manifest))
        if defs is not None:
            (kit / "def").mkdir(parents=True, exist_ok=True)
            for name, lines in defs.items():
                (kit / "def" / name).write_text(lines)
        return kit

    def test_counts_from_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = self._kit_dir(tmp, manifest={
                "counts": {"exports_total": 42},
                "modules": [{"name": "coredll.dll", "exports": 7},
                            {"name": "other.dll", "exports": 3}]})
            self.assertEqual(RT.kit_test_counts(kit), (42, 7))

    def test_counts_fallback_to_def_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = self._kit_dir(tmp, defs={
                "coredll.def": "LIBRARY coredll\nEXPORTS\n"
                               "Foo @1\nBar @2\n",
                "other.def": "LIBRARY other\nEXPORTS\nBaz @1\n",
                "ALL.def": "; index\nMODULE coredll.def EXPORTS 2\n"})
            self.assertEqual(RT.kit_test_counts(kit), (3, 2))

    def test_generated_header_carries_kit_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = self._kit_dir(tmp, manifest={
                "counts": {"exports_total": 42},
                "modules": [{"name": "coredll.dll", "exports": 7}]})
            out = Path(tmp) / "kittest_counts.h"
            RT.write_kittest_counts(kit, out)
            text = out.read_text()
            self.assertIn('#define KITTEST_EXPORTS 42', text)
            self.assertIn('#define KITTEST_COREDLL_EXPORTS 7', text)
            self.assertIn('"KIT-OK exports=42 coredll=7\\n"', text)


class TestParseExcludes(unittest.TestCase):
    def test_consume_ir(self):
        self.assertEqual(
            consume_ir.parse_excludes(
                ["--exclude", "Foo.dll:Bar", "--exclude", "x.dll:Y"]),
            {("foo.dll", "Bar"), ("x.dll", "Y")})
        self.assertEqual(consume_ir.parse_excludes([]), set())
        self.assertEqual(consume_ir.EXCLUDE, set())

    def test_consume_v4(self):
        self.assertEqual(
            consume_v4.parse_excludes(["--exclude", "Foo.dll:Bar"]),
            {("foo.dll", "Bar")})
        self.assertEqual(consume_v4.EXCLUDE, set())

    def test_clean_return(self):
        self.assertEqual(
            clean_return.parse_excludes(["--exclude", "Foo.dll:Bar"]),
            {("foo.dll", "Bar")})
        self.assertEqual(clean_return.EXCLUDE, set())


class TestCliDefaults(unittest.TestCase):
    def test_no_default_inference(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                G.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("no default", buf.getvalue())
        self.assertIn("stub mode", buf.getvalue())

    def test_missing_inference_file_rejected(self):
        with self.assertRaises(ValueError):
            G.analyze_image("nonexistent-emmc.img",
                            inference_path="/nonexistent/inf.json")


if __name__ == "__main__":
    unittest.main()
