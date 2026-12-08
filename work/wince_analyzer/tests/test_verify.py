"""Tests for sdk/verify.py on synthetic mini-kits (no device data).

Builds a tiny kit by hand in a temp dir (2 modules, a handful of
exports), runs the verifier, and checks pass/fail behaviour plus
the old-kit subset logic with a synthetic old kit.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.sdk.verify import verify_kit  # noqa: E402

TYPES = ("#ifndef WINCE_TYPES_H\n#define WINCE_TYPES_H\n"
         "typedef unsigned int DWORD;\ntypedef void *HANDLE;\n"
         "#endif\n")


def _mini_kit(root: Path, break_def: bool = False) -> Path:
    kit = root / "DevKit"
    (kit / "include").mkdir(parents=True)
    (kit / "def").mkdir(parents=True)
    mods = [
        {"name": "alpha.dll", "path": "\\Windows\\alpha.dll",
         "size": 100, "sha256": "a" * 64, "crc32": "00000001",
         "exports": 2, "exports_named": 2, "exports_ordinal_only": 0,
         "exports_forwarders": 0, "machine": 0x1C2, "timestamp": 0,
         "image_base": 0x10000, "entry_rva": 0x1000, "sections": 1,
         "imports": 0, "has_resources": False, "has_debug": False,
         "def": "alpha.def", "header": "alpha.h",
         "sig": {"inferred": 1, "unknown": 1}},
        {"name": "beta.dll", "path": "\\Windows\\beta.dll",
         "size": 50, "sha256": "b" * 64, "crc32": "00000002",
         "exports": 1, "exports_named": 0, "exports_ordinal_only": 1,
         "exports_forwarders": 0, "machine": 0x1C2, "timestamp": 0,
         "image_base": 0x10000, "entry_rva": 0x1000, "sections": 1,
         "imports": 0, "has_resources": False, "has_debug": False,
         "def": "beta.def", "header": "beta.h",
         "sig": {"inferred": 0, "unknown": 1}},
    ]
    manifest = {
        "tool": "wince-analyzer 1.0",
        "image": {"kind": "synthetic", "sha256": "c" * 64, "size": 1},
        "os": "6.0", "cpu_type": 0x1C2, "load_base": 0x80200000,
        "ram_start": 0, "ram_end": 0, "build_date": None,
        "counts": {"modules": 2, "modules_excluded": 0,
                   "exports_total": 2 if break_def else 3,
                   "exports_named": 2, "exports_ordinal_only": 1,
                   "exports_forwarders": 0,
                   "sig_inferred": 1,
                   "sig_unknown": 2, "callsites_exports": 0,
                   "dup_normalized": 0, "rom_files": 0, "fat_files": 0,
                   "provenance": {"shipped": 2, "user_added": 0,
                                  "runtime_generated": 0, "unknown": 0,
                                  "excluded": 0}},
        "modules": mods,
    }
    # NOTE: when break_def is True the manifest total (3) disagrees
    # with the def files below (2) on purpose.
    (kit / "manifest.json").write_text(json.dumps(manifest, indent=1))
    (kit / "include" / "wince_types.h").write_text(TYPES)
    (kit / "include" / "alpha.h").write_text(
        '#ifndef WINCE_ALPHA_H\n#define WINCE_ALPHA_H\n'
        '#include "wince_types.h"\n'
        '/* INFERRED (high, callsites:12-agree): AlphaFn @1 */\n'
        '/* NAMING-GENERATED (high): AlphaFn -- names are '
        'evidence-derived, NOT documented names.\n'
        '   a0 -> h [handle, plausible: input-type:HANDLE]\n'
        '*/\n'
        'extern DWORD AlphaFn(HANDLE h);\n'
        '/* UNKNOWN SIGNATURE: BetaFn ordinal 2 - no evidence */\n'
        '/* NAMING-GENERATED (none): BetaFn -- placeholder prototype '
        'kept as-is; device evidence, if any, is listed above. '
        'Names are NOT documented names. */\n'
        'extern void* BetaFn(void);\n'
        '#endif\n')
    (kit / "include" / "beta.h").write_text(
        '#ifndef WINCE_BETA_H\n#define WINCE_BETA_H\n'
        '#include "wince_types.h"\n'
        '/* UNKNOWN SIGNATURE: ordinal-only ordinal 5 - no evidence */\n'
        '/* NAMING-GENERATED (none): Ordinal_5 -- placeholder '
        'prototype kept as-is; device evidence, if any, is listed '
        'above. Names are NOT documented names. */\n'
        'extern void* Ordinal_5(void);\n'
        '#endif\n')
    (kit / "include" / "wince.h").write_text(
        '#ifndef WINCE_H\n#define WINCE_H\n'
        '#include "wince_types.h"\n'
        '#include "alpha.h"\n#include "beta.h"\n#endif\n')
    (kit / "def" / "alpha.def").write_text(
        "LIBRARY alpha\nEXPORTS\nAlphaFn @1\nBetaFn @2\n")
    beta_defs = "LIBRARY beta\nEXPORTS\nOrdinal_5 @5 NONAME\n"
    if break_def:
        beta_defs = "LIBRARY beta\nEXPORTS\n"
    (kit / "def" / "beta.def").write_text(beta_defs)
    (kit / "def" / "ALL.def").write_text(
        "MODULE alpha.def EXPORTS 2 SIZE 0x00000064 SHA256 " + "a" * 64 + "\n"
        "MODULE beta.def EXPORTS 1 SIZE 0x00000032 SHA256 " + "b" * 64 + "\n")
    prov = {
        "tool": "wince-analyzer 1.0",
        "image": {"kind": "synthetic"},
        "files": [{"path": "\\Windows\\alpha.dll", "size": 100,
                   "sha256": "a" * 64, "class": "SHIPPED",
                   "evidence": ["image-table:ROM-TOC"], "in_kit": True},
                  {"path": "\\Windows\\beta.dll", "size": 50,
                   "sha256": "b" * 64, "class": "SHIPPED",
                   "evidence": ["image-table:ROM-TOC"], "in_kit": True}],
        "modules": [{"name": "alpha.dll", "path": "\\Windows\\alpha.dll",
                     "class": "SHIPPED", "exports": 2,
                     "evidence": ["image-table:ROM-TOC"], "in_kit": True},
                    {"name": "beta.dll", "path": "\\Windows\\beta.dll",
                     "class": "SHIPPED", "exports": 1,
                     "evidence": ["image-table:ROM-TOC"], "in_kit": True}],
        "excluded": [],
        "counts": {"shipped": 2, "user_added": 0, "runtime_generated": 0,
                   "unknown": 0, "excluded": 0},
    }
    (kit / "provenance.json").write_text(json.dumps(prov, indent=1))
    (kit / "inventory.txt").write_text(
        "# inventory\nFILE \\Windows\\alpha.dll SIZE 0x00000064 "
        "SHA256 " + "a" * 64 + " ORIGIN rom-toc\n"
        "FILE \\Windows\\beta.dll SIZE 0x00000032 SHA256 " + "b" * 64 +
        " ORIGIN rom-toc\n")
    (kit / "registry.txt").write_text(
        "# registry\n# Registry hives parsed: keys 0 values 0.\n")
    (kit / "profile.txt").write_text("OS 6.0 build 0 platform 3\n")
    (kit / "modules.txt").write_text(
        "MODULE alpha.dll PATH \\Windows\\alpha.dll EXPORTS 2\n"
        "MODULE beta.dll PATH \\Windows\\beta.dll EXPORTS 1\n")
    (kit / "COVERAGE.txt").write_text(
        "wince-analyzer 1.0 COVERAGE\noverall: PASS\n"
        "provenance: PASS shipped 2 user_added 0 runtime_generated 0 "
        "unknown 0 excluded 0\n"
        "headers-compile: PASS\n"
        "sig: inferred 1 unknown 2\n"
        "naming: PASS convention hungarian named 1 unknown 2 "
        "params_renamed 1\n"
        "callsites: exports_with_callsite_evidence 0 / total_exports 3\n")
    (kit / "build-import-libs.sh").write_text("#!/bin/sh\n")
    (kit / "README.txt").write_text("synthetic kit\n")
    return kit


def _old_kit(root: Path, with_missing: bool = False) -> Path:
    old = root / "OldKit"
    (old / "def").mkdir(parents=True)
    (old / "def" / "alpha.def").write_text(
        "LIBRARY alpha\nEXPORTS\nAlphaFn @1\n")
    if with_missing:
        (old / "def" / "alpha.def").write_text(
            "LIBRARY alpha\nEXPORTS\nAlphaFn @1\nNoSuchFn @9\n")
    return old


class TestVerify(unittest.TestCase):
    def test_mini_kit_passes(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            passed, failures = verify_kit(kit)
            self.assertTrue(passed, failures)

    def test_broken_def_count_fails(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td), break_def=True)
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any("def export count" in f or "exports_total" in f
                                for f in failures), failures)

    def test_old_kit_subset_passes(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            old = _old_kit(Path(td))
            passed, failures = verify_kit(kit, old_kit=old)
            self.assertTrue(passed, failures)

    def test_old_kit_subset_fails_on_missing_name(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            old = _old_kit(Path(td), with_missing=True)
            passed, failures = verify_kit(kit, old_kit=old)
            self.assertFalse(passed)
            self.assertTrue(any("subset FAIL" in f for f in failures),
                            failures)

    def test_missing_naming_comment_fails(self):
        # Phase B: every export needs its NAMING-GENERATED comment.
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            hdr = kit / "include" / "alpha.h"
            text = hdr.read_text()
            text = text.replace(
                "/* NAMING-GENERATED (high): AlphaFn -- names are "
                "evidence-derived, NOT documented names.\n"
                "   a0 -> h [handle, plausible: input-type:HANDLE]\n"
                "*/\n", "")
            hdr.write_text(text)
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any("naming comments" in f for f in failures),
                            failures)

    def test_renamed_param_without_comment_line_fails(self):
        # A renamed parameter with no "a{i} -> <name> [" line in its
        # NAMING block is a name presented without its evidence.
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            hdr = kit / "include" / "alpha.h"
            text = hdr.read_text()
            text = text.replace(
                "   a0 -> h [handle, plausible: input-type:HANDLE]\n",
                "   a0 kept as placeholder (no per-arg evidence; "
                "kind NOT invented).\n")
            hdr.write_text(text)
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any("has no NAMING-GENERATED comment line" in f
                                for f in failures), failures)

    def test_decl_param_names(self):
        from wince_analyzer.sdk.verify import _decl_param_names
        self.assertEqual(
            _decl_param_names("extern DWORD Foo(HANDLE h, DWORD dwVal);"),
            ["h", "dwVal"])
        self.assertEqual(
            _decl_param_names("extern void Bar(void);"), [])
        self.assertEqual(
            _decl_param_names("extern int Baz(LPVOID pv, ...);"), ["pv"])
        self.assertEqual(
            _decl_param_names(
                "extern DWORD Q(int (*pfn)(int a), DWORD dw);"),
            ["pfn", "dw"])


class TestVerifyConventionalHeaders(unittest.TestCase):
    """DESIGN.md §8.1 (round 12, no-alias rule): the verifier's
    conventional-header checks are conditional only for windows.h
    (a kit generated before it existed still verifies). There are
    no alias checks any more -- instead ws2.h / lowercase
    shlwapi.h must be absent, and no header may be an include-only
    shim (windows.h / wince.h, the two genuine umbrellas, are
    exempt by name; a 0-export module header that includes only
    wince_types.h is not a shim)."""

    def _add(self, kit, name, text):
        (kit / "include" / name).write_text(text)

    def test_conventional_headers_pass(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "windows.h",
                      '#ifndef WINCE_WINDOWS_H\n#define WINCE_WINDOWS_H\n'
                      '#include "wince.h"\n#endif\n')
            self._add(kit, "winsock2.h",
                      '#ifndef WINCE_WINSOCK2_H\n'
                      '#define WINCE_WINSOCK2_H\n'
                      '#include "wince_types.h"\n'
                      'extern DWORD WSASockFn(DWORD a0);\n#endif\n')
            # Shlwapi.h is the shlwapi CONTENT header now (not an
            # alias): it declares, so it is not a shim.
            self._add(kit, "Shlwapi.h",
                      '#ifndef WINCE_SHLWAPI_H\n#define WINCE_SHLWAPI_H\n'
                      '#include "wince_types.h"\n'
                      'extern DWORD ShlwapiFn(DWORD a0);\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertTrue(passed, failures)

    def test_ws2_header_present_fails(self):
        # The old compatibility alias must not exist at all --
        # even in its correct include-the-target shape.
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "winsock2.h",
                      '#ifndef WINCE_WINSOCK2_H\n'
                      '#define WINCE_WINSOCK2_H\n'
                      '#include "wince_types.h"\n'
                      'extern DWORD WSASockFn(DWORD a0);\n#endif\n')
            self._add(kit, "ws2.h",
                      '#ifndef WINCE_WS2_H\n#define WINCE_WS2_H\n'
                      '#include "winsock2.h"\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any(
                'include/ws2.h must not exist' in f
                for f in failures), failures)

    def test_lowercase_shlwapi_present_fails(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "shlwapi.h",
                      '#ifndef WINCE_SHLWAPI_H\n#define WINCE_SHLWAPI_H\n'
                      '#include "wince_types.h"\n'
                      'extern DWORD ShlwapiFn(DWORD a0);\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any(
                'include/shlwapi.h must not exist' in f
                for f in failures), failures)

    def test_shim_header_fails(self):
        # A header that declares nothing and only includes another
        # kit header is a shim, whatever its name.
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "shim.h",
                      '#ifndef WINCE_SHIM_H\n#define WINCE_SHIM_H\n'
                      '#include "alpha.h"\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any(
                'include/shim.h is an alias/shim header' in f
                for f in failures), failures)

    def test_empty_module_header_is_not_a_shim(self):
        # A 0-export module header declares nothing but includes
        # only wince_types.h: it is empty, not a shim.
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "control.h",
                      '#ifndef WINCE_CONTROL_H\n#define WINCE_CONTROL_H\n'
                      '#include "wince_types.h"\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertTrue(passed, failures)

    def test_windows_h_wrong_target_fails(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _mini_kit(Path(td))
            self._add(kit, "windows.h",
                      '#ifndef WINCE_WINDOWS_H\n#define WINCE_WINDOWS_H\n'
                      '#include "wince_types.h"\n#endif\n')
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any(
                'include/windows.h does not include "wince.h"' in f
                for f in failures), failures)


def _dup_name_kit(root: Path, break_library: bool = False) -> Path:
    """Two modules sharing one file name, disambiguated stems
    (DESIGN.md §7.6): AppMain.exe x2 -> AppMain.def + AppMain_2.def.
    A name-derived LIBRARY check would fail the second module; the
    verifier must compare LIBRARY against the def file's own stem."""
    kit = root / "DevKit"
    (kit / "include").mkdir(parents=True)
    (kit / "def").mkdir(parents=True)

    def _mod(path, deff, hdr):
        return {"name": "AppMain.exe", "path": path,
                "size": 100, "sha256": "a" * 64, "crc32": "00000001",
                "exports": 0, "exports_named": 0, "exports_ordinal_only": 0,
                "exports_forwarders": 0, "machine": 0x1C2,
                "timestamp": 0, "image_base": 0x10000, "entry_rva": 0x1000,
                "sections": 1, "imports": 0, "has_resources": False,
                "has_debug": False, "def": deff, "header": hdr,
                "sig": {"inferred": 0, "unknown": 0}}

    mods = [_mod("\\\\NAND\\\\ToolsApp\\\\Calc\\\\AppMain.exe",
                 "AppMain.def", "AppMain.h"),
            _mod("\\\\NAND\\\\ToolsApp\\\\CDTimer\\\\AppMain.exe",
                 "AppMain_2.def", "AppMain_2.h")]
    manifest = {
        "tool": "wince-analyzer 1.0",
        "image": {"kind": "synthetic", "sha256": "c" * 64, "size": 1},
        "os": "6.0", "cpu_type": 0x1C2, "load_base": 0x80200000,
        "ram_start": 0, "ram_end": 0, "build_date": None,
        "counts": {"modules": 2, "modules_excluded": 0,
                   "exports_total": 0, "exports_named": 0,
                   "exports_ordinal_only": 0, "exports_forwarders": 0,
                   "sig_inferred": 0,
                   "sig_unknown": 0, "callsites_exports": 0,
                   "dup_normalized": 0, "rom_files": 0, "fat_files": 0,
                   "provenance": {"shipped": 2, "user_added": 0,
                                  "runtime_generated": 0, "unknown": 0,
                                  "excluded": 0}},
        "modules": mods,
    }
    (kit / "manifest.json").write_text(json.dumps(manifest, indent=1))
    (kit / "include" / "wince_types.h").write_text(TYPES)
    (kit / "include" / "AppMain.h").write_text(
        '#ifndef WINCE_APPMAIN_H\n#define WINCE_APPMAIN_H\n'
        '#include "wince_types.h"\n#endif\n')
    (kit / "include" / "AppMain_2.h").write_text(
        '#ifndef WINCE_APPMAIN_2_H\n#define WINCE_APPMAIN_2_H\n'
        '#include "wince_types.h"\n#endif\n')
    (kit / "include" / "wince.h").write_text(
        '#ifndef WINCE_H\n#define WINCE_H\n'
        '#include "wince_types.h"\n'
        '#include "AppMain.h"\n#include "AppMain_2.h"\n#endif\n')
    (kit / "def" / "AppMain.def").write_text(
        "LIBRARY AppMain\nEXPORTS\n")
    second_lib = "AppMain" if break_library else "AppMain_2"
    (kit / "def" / "AppMain_2.def").write_text(
        f"LIBRARY {second_lib}\nEXPORTS\n")
    (kit / "def" / "ALL.def").write_text(
        "MODULE AppMain.def EXPORTS 0 SIZE 0x00000064 SHA256 "
        + "a" * 64 + "\n"
        "MODULE AppMain_2.def EXPORTS 0 SIZE 0x00000064 SHA256 "
        + "a" * 64 + "\n")
    prov = {
        "tool": "wince-analyzer 1.0",
        "image": {"kind": "synthetic"},
        "files": [{"path": "\\\\ToolsApp\\\\Calc\\\\AppMain.exe",
                   "size": 100, "sha256": "a" * 64, "class": "SHIPPED",
                   "evidence": ["nand:imports-only-rom"], "in_kit": True},
                  {"path": "\\\\ToolsApp\\\\CDTimer\\\\AppMain.exe",
                   "size": 100, "sha256": "a" * 64, "class": "SHIPPED",
                   "evidence": ["nand:imports-only-rom"], "in_kit": True}],
        "modules": [
            {"name": "AppMain.exe",
             "path": "\\\\NAND\\\\ToolsApp\\\\Calc\\\\AppMain.exe",
             "class": "SHIPPED", "exports": 0,
             "evidence": ["nand:imports-only-rom"], "in_kit": True},
            {"name": "AppMain.exe",
             "path": "\\\\NAND\\\\ToolsApp\\\\CDTimer\\\\AppMain.exe",
             "class": "SHIPPED", "exports": 0,
             "evidence": ["nand:imports-only-rom"], "in_kit": True}],
        "excluded": [],
        "counts": {"shipped": 2, "user_added": 0, "runtime_generated": 0,
                   "unknown": 0, "excluded": 0},
    }
    (kit / "provenance.json").write_text(json.dumps(prov, indent=1))
    (kit / "inventory.txt").write_text(
        "# inventory\n"
        "FILE \\\\NAND\\\\ToolsApp\\\\Calc\\\\AppMain.exe SIZE 0x00000064 "
        "SHA256 " + "a" * 64 + " ORIGIN nand-fat\n"
        "FILE \\\\NAND\\\\ToolsApp\\\\CDTimer\\\\AppMain.exe "
        "SIZE 0x00000064 SHA256 " + "a" * 64 + " ORIGIN nand-fat\n")
    (kit / "registry.txt").write_text(
        "# registry\n# Registry hives parsed: keys 0 values 0.\n")
    (kit / "profile.txt").write_text("OS 6.0 build 0 platform 3\n")
    (kit / "modules.txt").write_text(
        "MODULE AppMain.exe PATH \\\\NAND\\\\ToolsApp\\\\Calc\\\\AppMain.exe "
        "EXPORTS 0\n"
        "MODULE AppMain.exe PATH \\\\NAND\\\\ToolsApp\\\\CDTimer\\\\AppMain.exe "
        "EXPORTS 0\n")
    (kit / "COVERAGE.txt").write_text(
        "wince-analyzer 1.0 COVERAGE\noverall: PASS\n"
        "provenance: PASS shipped 2 user_added 0 runtime_generated 0 "
        "unknown 0 excluded 0\n"
        "headers-compile: PASS\n"
        "sig: inferred 0 unknown 0\n"
        "naming: PASS convention hungarian named 0 unknown 0 "
        "params_renamed 0\n"
        "callsites: exports_with_callsite_evidence 0 / total_exports 0\n")
    (kit / "build-import-libs.sh").write_text("#!/bin/sh\n")
    (kit / "README.txt").write_text("synthetic kit\n")
    return kit


class TestVerifyDupNames(unittest.TestCase):
    def test_duplicate_name_disambiguated_stems_pass(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _dup_name_kit(Path(td))
            passed, failures = verify_kit(kit)
            self.assertTrue(passed, failures)

    def test_library_must_match_def_stem(self):
        with tempfile.TemporaryDirectory() as td:
            kit = _dup_name_kit(Path(td), break_library=True)
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any("LIBRARY" in f for f in failures),
                            failures)


if __name__ == "__main__":
    unittest.main()


class TestVerifyProvenanceChecks(unittest.TestCase):
    def _with_checks(self, kit, checks, shipped_content=0):
        prov = json.loads((kit / "provenance.json").read_text())
        prov["checks"] = checks
        prov["counts"]["shipped_content"] = shipped_content
        (kit / "provenance.json").write_text(json.dumps(prov, indent=1))
        man = json.loads((kit / "manifest.json").read_text())
        man["counts"]["provenance"]["shipped_content"] = shipped_content
        (kit / "manifest.json").write_text(json.dumps(man, indent=1))
        return kit

    def _checks(self):
        return {
            "registry": {"status": "dormant", "hives_found": 0,
                         "keys": 0, "values": 0, "records": 0,
                         "detail": "no hives found"},
            "flash_folders": {"status": "active", "platform_files": 0,
                              "application_files": 0, "detail": "none"},
            "content_data": {"status": "dormant", "extensions": [".zbf"],
                             "verified_no_pe_header": 0,
                             "shipped_content": 0, "detail": "none"},
        }

    def test_provenance_with_checks_section_passes(self):
        with tempfile.TemporaryDirectory() as td:
            kit = self._with_checks(_mini_kit(Path(td)), self._checks())
            passed, failures = verify_kit(kit)
            self.assertTrue(passed, failures)

    def test_provenance_with_malformed_checks_fails(self):
        bad = self._checks()
        del bad["registry"]["status"]
        with tempfile.TemporaryDirectory() as td:
            kit = self._with_checks(_mini_kit(Path(td)), bad)
            passed, failures = verify_kit(kit)
            self.assertFalse(passed)
            self.assertTrue(any("checks.registry" in f for f in failures),
                            failures)


class TestHeaderDeclarationsData(unittest.TestCase):
    """Round 25: data-export ``extern <type> Name[];`` lines count
    as header declarations, like function prototypes."""

    def test_data_declaration_counts(self):
        from wince_analyzer.sdk.verify import _header_declarations
        text = ("extern DWORD GetVersion(void);\n"
                "extern unsigned char uxpl_opterr[];\n"
                "extern unsigned char *pData;\n")
        self.assertEqual(
            _header_declarations(text),
            ["GetVersion", "uxpl_opterr"])
