"""Tests for the RETIRED dictionary as an evaluation-only asset.

work/tests/sigdb_eval.py (1,268 entries) is test-only ground truth
since the 2026-12-05 redirect dropped the dictionary from the tool.
These tests pin the asset's lookup behaviour (used by the post-hoc
benchmark work/tests/eval_v4_vs_sigdb.py) and GUARD the redirect:
no runtime module may import it, and sdk/sigdb.py must not exist.
The types-header compile checks stay: the prototypes are still C
prototypes and must be well-formed data.
"""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WORK_DIR = TESTS_DIR.parents[1]  # work/
sys.path.insert(0, str(WORK_DIR / "tests"))

from sigdb_eval import (  # noqa: E402
    SIGDB,
    load_wince_audit,
    lookup,
    lookup_by_name,
)
from wince_analyzer.sdk.types import WINCE_TYPES_H  # noqa: E402

CLANG = ["clang-18", "--target=armv5te-none-eabi", "-march=armv5te",
         "-mfloat-abi=soft", "-ffreestanding", "-fshort-wchar",
         "-fsyntax-only"]


class TestSigdbEvalAsset(unittest.TestCase):
    def test_lookup(self):
        proto = lookup("coredll.dll", "CreateFileW")
        self.assertIsNotNone(proto)
        self.assertIn("CreateFileW", proto)
        # DLL matched case-insensitively, name exactly.
        self.assertEqual(lookup("COREDLL.DLL", "CreateFileW"), proto)
        self.assertIsNone(lookup("coredll.dll", "createfilew"))
        self.assertIsNone(lookup("coredll.dll", "NoSuchExport"))
        self.assertIsNone(lookup("nosuch.dll", "CreateFileW"))

    def test_lookup_by_name(self):
        # A name known under coredll is found without a DLL.
        self.assertIsNotNone(lookup_by_name("CreateFileW"))
        self.assertIsNone(lookup_by_name("NoSuchExport"))

    def test_lookup_by_name_gated(self):
        # The eval asset's own gating helper still works (it is data
        # access, not tool runtime): an entry not in the verified set
        # is not returned by the gated fallback.
        verified = frozenset({("coredll.dll", "CreateFileW")})
        self.assertIsNone(lookup_by_name("InternetOpenW", verified))
        self.assertIsNotNone(lookup_by_name("CreateFileW", verified))
        self.assertIsNotNone(
            lookup_by_name("InternetOpenW",
                           frozenset({("wininet.dll", "InternetOpenW")})))
        self.assertIsNotNone(lookup_by_name("InternetOpenW"))
        gated = lookup_by_name(
            "CreateToolhelp32Snapshot",
            frozenset({("toolhelp.dll", "CreateToolhelp32Snapshot")}))
        self.assertIsNotNone(gated)
        self.assertIn("CreateToolhelp32Snapshot", gated)
        self.assertIsNone(
            lookup_by_name("CreateToolhelp32Snapshot", frozenset()))

    def test_load_wince_audit(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "wince-audit.json"
            p.write_text(json.dumps({
                "_meta": {"verified_total": 2},
                "coredll.dll": {
                    "CreateFileW": {"verdict": "ce-verified"},
                    "CreateFileA": {"verdict": "not-ce"},
                },
                "toolhelp.dll": {
                    "CreateToolhelp32Snapshot": {"verdict": "ce-verified"},
                },
            }))
            got = load_wince_audit(p)
            self.assertEqual(got, frozenset({
                ("coredll.dll", "CreateFileW"),
                ("toolhelp.dll", "CreateToolhelp32Snapshot"),
            }))
            self.assertEqual(load_wince_audit(None), frozenset())
            self.assertEqual(load_wince_audit(Path(td) / "missing.json"),
                             frozenset())
            p.write_text("{not json")
            with self.assertRaises(ValueError):
                load_wince_audit(p)

    def test_no_duplicates(self):
        self.assertEqual(len(SIGDB), len(set(SIGDB)))

    def test_all_prototypes_compile(self):
        with tempfile.TemporaryDirectory() as td:
            hdr = Path(td) / "sigdb_test.h"
            lines = [WINCE_TYPES_H]
            for proto in sorted(SIGDB.values()):
                lines.append(f"extern {proto};")
            hdr.write_text("\n".join(lines))
            r = subprocess.run([*CLANG, str(hdr)], capture_output=True,
                               text=True, timeout=120)
            self.assertEqual(r.returncode, 0,
                             f"sigdb prototypes do not compile:\n"
                             f"{r.stderr[:2000]}")

    def test_types_header_compiles_standalone(self):
        with tempfile.TemporaryDirectory() as td:
            hdr = Path(td) / "wince_types.h"
            hdr.write_text(WINCE_TYPES_H)
            r = subprocess.run([*CLANG, str(hdr)], capture_output=True,
                               text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr[:2000])


class TestSigdbNotLoadedByTool(unittest.TestCase):
    """Guard for the 2026-12-05 redirect: the dictionary is test-only."""

    def test_sdk_sigdb_module_does_not_exist(self):
        self.assertFalse(
            (WORK_DIR / "wince_analyzer" / "sdk" / "sigdb.py").exists(),
            "sdk/sigdb.py must not exist: the dictionary was dropped "
            "from the tool")

    def test_no_runtime_module_imports_the_dictionary(self):
        # No .py under wince_analyzer/ outside tests/ may import
        # sigdb (sdk.sigdb) or the eval asset (sigdb_eval).
        bad = []
        import_re = re.compile(r"^\s*(from|import)\s+\S*sigdb", re.M)
        for py in (WORK_DIR / "wince_analyzer").rglob("*.py"):
            if "tests" in py.parts:
                continue
            text = py.read_text(errors="replace")
            if import_re.search(text) or "sigdb_eval" in text:
                bad.append(str(py.relative_to(WORK_DIR)))
        self.assertEqual(bad, [], f"runtime files importing sigdb: {bad}")

    def test_eval_asset_lives_under_tests(self):
        import sigdb_eval
        self.assertTrue(
            str(Path(sigdb_eval.__file__).resolve()).startswith(
                str((WORK_DIR / "tests").resolve())),
            f"sigdb_eval must live under work/tests, found "
            f"{sigdb_eval.__file__}")


if __name__ == "__main__":
    unittest.main()
