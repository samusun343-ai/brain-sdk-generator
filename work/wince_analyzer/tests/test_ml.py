"""Tests for the round-3 distilled ML model loader
(work/wince_analyzer/extract/ml_predict.py).

All feature dicts here are hand-built synthetic fixtures
(TestAlpha, TestBeta, ...); nothing comes from any device image.
The tests pin:

- the distilled scorer is deterministic and returns a valid argc
  class (0..9) and a proper probability distribution;
- the conditional tables dominate as designed: a matching Ghidra
  nargs / prologue nargs steers the prediction, while name tokens
  alone give the prior-ish answer;
- arg-kind prediction returns 'ptr'/'scalar' and follows the
  Ghidra param-kind rate when present;
- the shipped model file (work/inference/round3-ml-model.json) is
  valid JSON, has the documented keys, contains no per-export
  device data (only aggregated tables + a token vocabulary), and
  carries no dictionary/sigdb provenance;
- the training script never loads the dictionary / sigdb / dict-v4
  (checked by source inspection: those paths must not appear as
  loaded inputs).
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import ml_predict as MP  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
MODEL_PATH = os.path.join(SANDBOX, "work", "inference",
                          "round3-ml-model.json")
TRAIN_PATH = os.path.join(SANDBOX, "work", "inference", "round3_ml.py")


def synth_model():
    """A tiny synthetic distilled model (invented numbers)."""
    return {
        "model": "test-synth",
        "classes": [0, 1, 2, 3],
        "vocab": ["get", "set", "create", "window", "foo"],
        "log_prior": {"0": -2.0, "1": -0.7, "2": -1.2, "3": -2.5},
        "token_logprob": {
            "0": {"get": -3.0, "set": -3.0, "create": -3.0,
                  "window": -3.0, "foo": -3.0},
            "1": {"get": -0.5, "set": -2.0, "create": -2.5,
                  "window": -1.0, "foo": -3.0},
            "2": {"get": -2.5, "set": -0.5, "create": -1.0,
                  "window": -2.0, "foo": -3.0},
            "3": {"get": -3.0, "set": -3.0, "create": -0.5,
                  "window": -2.5, "foo": -3.0},
        },
        "p_argc_given_ghidra_nargs": {
            "1": {"0": 0.05, "1": 0.90, "2": 0.04, "3": 0.01},
            "2": {"0": 0.005, "1": 0.01, "2": 0.98, "3": 0.005},
        },
        "p_argc_given_callsite_nargs": {},
        "p_argc_given_prologue_nargs": {
            "2": {"0": 0.005, "1": 0.005, "2": 0.985, "3": 0.005},
        },
        "pos_ptr_rate": {"0": {"ptr_rate": 0.05, "n": 100},
                         "1": {"ptr_rate": 0.06, "n": 80}},
        "ghidra_kind_ptr_rate": {
            "ptr": {"ptr_rate": 0.9, "n": 50},
            "scalar": {"ptr_rate": 0.05, "n": 200},
            "unk": {"ptr_rate": 0.1, "n": 10},
        },
    }


def feat(tokens, ghidra_nargs=-1, cs_mode=-1, prologue=-1,
         ghidra_kinds=None):
    return {"tokens": list(tokens), "ghidra_nargs": ghidra_nargs,
            "cs_mode": cs_mode, "prologue": prologue,
            "ghidra_kinds": list(ghidra_kinds or [])}


class TestDistilledScorer(unittest.TestCase):
    def test_name_tokens_drive_prediction(self):
        m = synth_model()
        # 'get' + 'window' favour class 1 in the synthetic table.
        self.assertEqual(MP.predict_argc(m, feat(["get", "window"])), 1)
        # 'set' favours class 2.
        self.assertEqual(MP.predict_argc(m, feat(["set", "foo"])), 2)

    def test_ghidra_table_steers_prediction(self):
        m = synth_model()
        # Name tokens favour class 1, but Ghidra nargs=2 is sharp.
        self.assertEqual(
            MP.predict_argc(m, feat(["get", "window"],
                                    ghidra_nargs=2)), 2)

    def test_prologue_table_steers_prediction(self):
        m = synth_model()
        self.assertEqual(
            MP.predict_argc(m, feat(["get", "window"],
                                    prologue=2)), 2)

    def test_proba_is_distribution(self):
        m = synth_model()
        for f in (feat(["get"]), feat(["set"], ghidra_nargs=2),
                  feat(["create", "window"], prologue=2)):
            p = MP.predict_argc_proba(m, f)
            self.assertEqual(set(p), {0, 1, 2, 3})
            self.assertAlmostEqual(sum(p.values()), 1.0, places=6)
            self.assertTrue(all(0.0 <= v <= 1.0 for v in p.values()))
            self.assertEqual(max(p, key=lambda c: p[c]),
                             MP.predict_argc(m, f))

    def test_deterministic(self):
        m = synth_model()
        f = feat(["get", "window"], ghidra_nargs=2)
        self.assertEqual(MP.predict_argc(m, f),
                         MP.predict_argc(m, f))
        self.assertEqual(MP.predict_argc_proba(m, f),
                         MP.predict_argc_proba(m, f))

    def test_unknown_tokens_fall_back_to_prior(self):
        m = synth_model()
        # No known token and no tables: class 1 has the best prior.
        self.assertEqual(MP.predict_argc(m, feat(["zzzz"])), 1)

    def test_arg_kind_follows_ghidra_param_kind(self):
        m = synth_model()
        self.assertEqual(
            MP.predict_arg_kind(m, feat(["get"], ghidra_kinds=["ptr"]),
                                0), "ptr")
        self.assertEqual(
            MP.predict_arg_kind(m, feat(["get"],
                                        ghidra_kinds=["scalar"]), 0),
            "scalar")

    def test_arg_kind_falls_back_to_position_rate(self):
        m = synth_model()
        self.assertEqual(MP.predict_arg_kind(m, feat(["get"]), 0),
                         "scalar")
        self.assertEqual(MP.predict_arg_kind(m, feat(["get"]), 1),
                         "scalar")

    def test_name_tokenizer(self):
        self.assertEqual(MP.name_tokens("GetWindowTextW"),
                         ["get", "window", "text", "w"])
        self.assertEqual(MP.name_tokens("CreateFile"),
                         ["create", "file"])
        self.assertEqual(MP.name_tokens("foo_bar2baz"),
                         ["foo", "bar", "2", "baz"])


class TestShippedModelFile(unittest.TestCase):
    def test_model_file_is_valid_and_documented(self):
        self.assertTrue(os.path.exists(MODEL_PATH),
                        "shipped model %s missing" % MODEL_PATH)
        with open(MODEL_PATH) as fh:
            model = json.load(fh)
        for key in ("model", "classes", "vocab", "log_prior",
                    "token_logprob", "p_argc_given_ghidra_nargs",
                    "p_argc_given_callsite_nargs",
                    "p_argc_given_prologue_nargs",
                    "pos_ptr_rate", "ghidra_kind_ptr_rate"):
            self.assertIn(key, model)
        self.assertEqual(model["model"], "round3-ml-distilled-v1")
        self.assertGreater(model["n_train"], 1000)
        self.assertGreater(len(model["vocab"]), 50)

    def test_model_file_has_no_per_export_data(self):
        with open(MODEL_PATH) as fh:
            raw = fh.read()
        # Aggregated tables only: no module filenames, no export
        # names, no ordinals.
        for needle in (".dll", "coredll", "CeSetDirectCall",
                       "SetLowestScheduledPriority"):
            self.assertNotIn(needle, raw.lower())

    def test_model_file_has_no_dictionary_provenance(self):
        with open(MODEL_PATH) as fh:
            raw = fh.read().lower()
        for needle in ("sigdb", "dict-v4", "dictionary"):
            self.assertNotIn(needle, raw)

    def test_shipped_model_predicts_on_synthetic_features(self):
        with open(MODEL_PATH) as fh:
            model = json.load(fh)
        pred = MP.predict_argc(
            model, feat(["get", "window"], ghidra_nargs=1))
        self.assertIn(pred, [int(c) for c in model["classes"]])
        proba = MP.predict_argc_proba(
            model, feat(["get", "window"], ghidra_nargs=1))
        self.assertAlmostEqual(sum(proba.values()), 1.0, places=6)

    def test_training_script_loads_no_dictionary(self):
        with open(TRAIN_PATH) as fh:
            src = fh.read()
        # No load path to a dropped source may appear. (The words
        # 'sigdb'/'dict-v4' legitimately appear in comments stating
        # the exclusion, so the check targets file references.)
        for needle in ("sigdb_eval", "inference-v4-dict.json",
                       "ablation/inference-v4-dict"):
            self.assertNotIn(needle, src)
        # The only inference base it loads is final3.
        self.assertIn("inference-v4.1-v5-final3.json", src)


if __name__ == "__main__":
    unittest.main()
