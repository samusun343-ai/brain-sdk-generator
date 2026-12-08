"""Round-5 robustness tests for the unified CLI (synthetic fixtures only).

Covers the fail-fast input validation and the error-path handling
added in round 5: every subcommand must return exit code 2 with a
stage-named message on bad input (never an uncaught traceback), and
contradictory flag pairs / silently-ignored options must be rejected
or warned about up front.

No device image is used here: inputs are empty / truncated / missing
files, a directory, or a synthetic FAT image.
"""

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.cli import main, stage_infer  # noqa: E402
from wince_analyzer.tests.synth_fat import build_fat_image  # noqa: E402


def _empty_image(tmp: Path) -> str:
    p = tmp / "empty.img"
    p.write_bytes(b"")
    return str(p)


def _synthetic_emmc() -> str:
    """A small MBR+FAT16 image: passes the image-shape checks
    (exists, is a file, non-empty) but has no XIP ROM, so any run
    reaches the parse stage and fails there — after the up-front
    validation under test has had its chance to fire first."""
    vol = build_fat_image(16, [
        {"path": "HELLO.TXT", "content": b"hello synthetic"},
        {"path": "SUB\\INNER.BIN", "content": b"\x00\x01\x02\x03"},
    ])
    vol_bytes = Path(vol).read_bytes()
    Path(vol).unlink()
    sectors = (len(vol_bytes) + 511) // 512
    mbr = bytearray(512)
    e = 0x1BE
    mbr[e + 4] = 0x0E
    struct.pack_into("<II", mbr, e + 8, 1, sectors)
    mbr[510:512] = b"\x55\xaa"
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(bytes(mbr))
    f.write(vol_bytes)
    f.close()
    return f.name


def _run(args):
    """main() with stdout/stderr captured; returns (rc, stderr)."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(args)
    return rc, err.getvalue()


class TestSubcommandErrorPaths(unittest.TestCase):
    """Missing / directory / empty image: rc 2, stage named, no raise."""

    def test_extract_missing_image(self):
        rc, err = _run(["extract", "/nonexistent.img", "--out", "/tmp/e1"])
        self.assertEqual(rc, 2)
        self.assertIn("extract", err)
        self.assertIn("/nonexistent.img", err)

    def test_infer_missing_image(self):
        rc, err = _run(["infer", "/nonexistent.img", "--out", "/tmp/i1"])
        self.assertEqual(rc, 2)
        self.assertIn("infer", err)

    def test_coverage_missing_image(self):
        rc, err = _run(["coverage", "/nonexistent.img", "--out", "/tmp/c1"])
        self.assertEqual(rc, 2)
        self.assertIn("coverage", err)

    def test_generate_missing_image(self):
        rc, err = _run(["generate", "/nonexistent.img", "--out", "/tmp/g1"])
        self.assertEqual(rc, 2)
        self.assertIn("generate", err)

    def test_info_missing_image(self):
        rc, err = _run(["info", "/nonexistent.img"])
        self.assertEqual(rc, 2)
        self.assertIn("info", err)

    def test_directory_as_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            for cmd in ("extract", "infer", "coverage", "generate"):
                rc, err = _run([cmd, tmp, "--out", tmp + "/o"])
                self.assertEqual(rc, 2, cmd)
                self.assertIn("not a file", err, cmd)
            rc, err = _run(["info", tmp])
            self.assertEqual(rc, 2)
            self.assertIn("not a file", err)

    def test_empty_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = _empty_image(Path(tmp))
            for cmd in ("extract", "infer", "coverage", "generate"):
                rc, err = _run([cmd, empty, "--out", tmp + "/o"])
                self.assertEqual(rc, 2, cmd)
                self.assertIn("empty", err, cmd)
            rc, err = _run(["analyze", empty, "--out", tmp + "/a"])
            self.assertEqual(rc, 2)
            self.assertIn("empty", err)

    def test_extract_truncated_image_no_traceback(self):
        # A 512-byte zero file is not an MBR image: FatError must be
        # reported as an error, not raised out of main().
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "trunc.img"
            p.write_bytes(b"\x00" * 512)
            rc, err = _run(["extract", str(p), "--out", tmp + "/o"])
            self.assertEqual(rc, 2)
            self.assertIn("extract", err)
            self.assertNotIn("Traceback", err)


class TestConflictingFlags(unittest.TestCase):
    def test_only_and_from_conflict(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--only", "parse", "--from", "generate"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--only", err)
            self.assertIn("--from", err)

    def test_no_infer_and_inference_conflict(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--no-infer", "--inference",
                                tmp + "/x.json"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--no-infer", err)
            self.assertIn("--inference", err)

    def test_only_verify_with_skip_verify_runs_nothing(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--only", "verify", "--skip-verify"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("no stages", err)

    def test_negative_limit_modules_rejected(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--limit-modules", "-1"])
                self.assertEqual(rc, 2)
                self.assertIn("--limit-modules", err)
                rc, err = _run(["infer", img, "--out", tmp + "/i",
                                "--limit-modules", "-2"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--limit-modules", err)

    def test_bad_screen_rejected(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--screen", "abc"])
                self.assertEqual(rc, 2)
                self.assertIn("--screen", err)
                # Valid forms still pass validation (they fail later,
                # at the parse stage, not on --screen).
                rc, err = _run(["analyze", img, "--out", tmp + "/b",
                                "--screen", "800x480"])
                self.assertEqual(rc, 2)
                self.assertNotIn("--screen", err)
        finally:
            Path(img).unlink()

    def test_out_pointing_at_a_file(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                not_a_dir = Path(tmp) / "not-a-dir"
                not_a_dir.write_text("x")
                rc, err = _run(["analyze", img, "--out", str(not_a_dir)])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--out", err)
            self.assertIn("not a directory", err)


class TestOptionalFileValidation(unittest.TestCase):
    """Missing / malformed --inference / --fat-inventory /
    --retired-conflicts must fail fast, before any stage runs."""

    def test_missing_inference_file_fails_fast(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--inference", tmp + "/nope.json"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--inference", err)
            # Fails on the inference path, not on the (also bad) image.
            self.assertNotIn("no XIP region", err)

    def test_malformed_inference_file_fails_fast(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bad = Path(tmp) / "bad.json"
                bad.write_text(json.dumps({"coredll.dll": {"Foo": {}}}))
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--inference", str(bad)])
                self.assertEqual(rc, 2)
                self.assertIn("--inference", err)
                bad.write_text("[1, 2, 3]")
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--inference", str(bad)])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--inference", err)

    def test_missing_fat_inventory_fails_fast(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--fat-inventory", tmp + "/nope.json"])
                self.assertEqual(rc, 2)
                self.assertIn("--fat-inventory", err)
                rc, err = _run(["coverage", img, "--out", tmp + "/c",
                                "--fat-inventory", tmp + "/nope.json"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--fat-inventory", err)

    def test_fat_inventory_wrong_shape_fails_fast(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bad = Path(tmp) / "fat.json"
                bad.write_text(json.dumps({"files": 3}))
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--fat-inventory", str(bad)])
                self.assertEqual(rc, 2)
                self.assertIn("--fat-inventory", err)
                bad.write_text(json.dumps([{"name": "x"}]))
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--fat-inventory", str(bad)])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--fat-inventory", err)

    def test_missing_retired_conflicts_fails_fast(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["analyze", img, "--out", tmp + "/a",
                                "--retired-conflicts", tmp + "/nope.json"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--retired-conflicts", err)

    def test_generate_validates_optional_files(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, err = _run(["generate", img, "--out", tmp + "/g",
                                "--inference", tmp + "/nope.json"])
                self.assertEqual(rc, 2)
                self.assertIn("--inference", err)
                rc, err = _run(["generate", img, "--out", tmp + "/g",
                                "--screen", "wide"])
        finally:
            Path(img).unlink()
            self.assertEqual(rc, 2)
            self.assertIn("--screen", err)


class TestIgnoredOptionsWarned(unittest.TestCase):
    def test_limit_modules_warned_with_precomputed_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf = Path(tmp) / "inf.json"
            inf.write_text(json.dumps({"kernel.dll": {}}))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                summary = stage_infer(Path(_empty_image(Path(tmp))),
                                      Path(tmp), str(inf), False,
                                      limit_modules=2)
            self.assertEqual(summary["mode"], "precomputed")
            self.assertIn("--limit-modules", err.getvalue())
            self.assertIn("ignored", err.getvalue())

    def test_limit_modules_warned_in_stub_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                summary = stage_infer(Path(_empty_image(Path(tmp))),
                                      Path(tmp), None, True,
                                      limit_modules=2)
            self.assertEqual(summary["mode"], "stub")
            self.assertIn("--limit-modules", err.getvalue())


class TestCapstoneMissing(unittest.TestCase):
    def test_run_inference_reports_capstone_plainly(self):
        import wince_analyzer.extract.infer as infer_mod
        with mock.patch.object(infer_mod, "Cs", None):
            with self.assertRaises(RuntimeError) as ctx:
                infer_mod.run_inference("/nonexistent.img", "/tmp/o")
            self.assertIn("capstone", str(ctx.exception))
            self.assertIn("pip install", str(ctx.exception))


class TestValidInputsUnchanged(unittest.TestCase):
    """The validation must not disturb a valid run: the synthetic FAT
    image still inventories, and --only with spaces/duplicates still
    resolves in pipeline order."""

    def test_extract_synthetic_image_still_works(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc, _err = _run(["extract", img, "--out", tmp])
                self.assertEqual(rc, 0)
                inv = json.loads(
                    (Path(tmp) / "fat-inventory.json").read_text())
                self.assertEqual(len(inv), 2)
        finally:
            Path(img).unlink()

    def test_only_with_spaces_and_duplicates(self):
        from wince_analyzer.cli import _resolve_stages
        self.assertEqual(_resolve_stages("verify, parse, parse", None),
                         ["parse", "verify"])


if __name__ == "__main__":
    unittest.main()
