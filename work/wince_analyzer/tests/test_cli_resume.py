"""Tests for deferred patch 01 (resume gating) — add as
wince_analyzer/tests/test_cli_resume.py AFTER applying
01-resume-gating.patch.  Synthetic fixtures only; the pipeline stage
functions are stubbed out so the gating logic is tested without a
real ROM image.
"""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.cli import run_pipeline  # noqa: E402


def _stubbed():
    """(patcher, stubs): run_pipeline with every stage function
    replaced by a Mock returning a stage summary shaped like the
    real one (run_pipeline prints model/files/mode/counts/status
    from it).  NOTE: patch.multiple returns {} when explicit Mock
    values are passed, so the stubs dict is returned separately."""
    stubs = {
        "stage_parse": mock.Mock(return_value={
            "stage": "parse", "model": "X", "rom_modules": 0,
            "rom_files": 0}),
        "stage_extract": mock.Mock(return_value={
            "stage": "extract", "files": 0}),
        "stage_infer": mock.Mock(return_value={
            "stage": "infer", "mode": "stub"}),
        "stage_coverage": mock.Mock(return_value={
            "stage": "coverage", "counts": {}}),
        "stage_generate": mock.Mock(return_value={
            "stage": "generate"}),
        "stage_verify": mock.Mock(return_value={
            "stage": "verify", "status": "pass"}),
    }
    return mock.patch.multiple("wince_analyzer.cli", **stubs), stubs


class TestResumeGating(unittest.TestCase):
    def test_only_parse_does_not_demand_fat_inventory(self):
        # The pre-patch bug, observed live: `--only parse` did the
        # parse and THEN failed demanding fat-inventory.json.
        with tempfile.TemporaryDirectory() as tmp:
            patcher, stubs = _stubbed()
            with patcher:
                manifest = run_pipeline(Path("/nonexistent.img"),
                                        Path(tmp), only="parse")
            self.assertEqual(list(manifest["stages"]), ["parse"])
            stubs["stage_parse"].assert_called_once()

    def test_only_verify_needs_only_the_kit(self):
        with tempfile.TemporaryDirectory() as tmp:
            patcher, stubs = _stubbed()
            with patcher:
                manifest = run_pipeline(Path("/nonexistent.img"),
                                        Path(tmp), only="verify")
            self.assertEqual(list(manifest["stages"]), ["verify"])
            stubs["stage_verify"].assert_called_once()

    def test_only_generate_demands_saved_inputs(self):
        # generate consumes the FAT inventory and the inference, so
        # without an extract/infer stage, explicit flags, or saved
        # files it must still fail naming the missing intermediate —
        # that is the documented resume contract ("--from <stage>
        # requires the earlier stages' intermediates").  What the
        # patch fixes is demanding them when generate is NOT
        # selected (e.g. --only parse/verify).  With both inputs
        # given explicitly, generate runs without any saved file.
        with tempfile.TemporaryDirectory() as tmp:
            patcher, _stubs = _stubbed()
            with patcher:
                with self.assertRaises(ValueError) as ctx:
                    run_pipeline(Path("/nonexistent.img"), Path(tmp),
                                 only="generate")
            self.assertIn("fat-inventory.json", str(ctx.exception))
            patcher, stubs = _stubbed()
            with patcher:
                run_pipeline(Path("/nonexistent.img"), Path(tmp),
                             only="generate",
                             fat_inventory="/tmp/fat.json",
                             inference="/tmp/inf.json")
            args = stubs["stage_generate"].call_args[0]
            self.assertEqual(args[3], "/tmp/fat.json")  # fat_inv
            self.assertEqual(args[4], "/tmp/inf.json")  # inference

    def test_only_coverage_still_demands_fat_inventory(self):
        # coverage DOES consume the FAT inventory, so without an
        # extract stage, a --fat-inventory, or a saved file it must
        # still fail — naming the missing file.
        with tempfile.TemporaryDirectory() as tmp:
            patcher, _stubs = _stubbed()
            with patcher:
                with self.assertRaises(ValueError) as ctx:
                    run_pipeline(Path("/nonexistent.img"), Path(tmp),
                                 only="coverage")
            self.assertIn("fat-inventory.json", str(ctx.exception))

    def test_from_generate_resume_without_parse_json(self):
        # Resuming at generate needs no parse.json (audit output no
        # stage reads) when the inputs generate consumes are given.
        with tempfile.TemporaryDirectory() as tmp:
            patcher, stubs = _stubbed()
            with patcher:
                run_pipeline(Path("/nonexistent.img"), Path(tmp),
                             from_stage="generate",
                             inference="/tmp/inf.json",
                             fat_inventory="/tmp/fat.json")
            stubs["stage_generate"].assert_called_once()
            stubs["stage_parse"].assert_not_called()


if __name__ == "__main__":
    unittest.main()
