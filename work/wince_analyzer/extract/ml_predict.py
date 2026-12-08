"""Runtime loader for the round-3 distilled ML model.

The model is a DATA asset (work/inference/round3-ml-model.json),
trained during development from device-derived evidence only and
shipped with the tool. This module contains no per-export data and
learns nothing at runtime: it loads the JSON model and combines
its parts log-linearly.

Scoring for arg count (classes 0..8, 9 = "9+"):
  score(c) = log P(c)                          (class prior)
           + sum of token log-probs            (name subwords)
           + w_g * log P(c | ghidra_nargs)     (if Ghidra has nargs)
           + w_s * log P(c | callsite_nargs)   (if call sites vote)
           + w_p * log P(c | prologue_nargs)   (if a prologue count
                                                was measured)
Weights (w_g=1.0, w_s=1.0, w_p=1.5) are the combination weights of
this loader, fixed here; the tables themselves come from the JSON
model file. Arg kinds use the per-position pointer rates and the
Ghidra param-kind pointer rates from the same file.

Feature extraction here mirrors round3_ml.raw_features for the
fields the distilled model needs (name tokens, ghidra_nargs,
callsite nargs mode, prologue count). It deliberately does NOT
re-implement the RandomForest prototype.
"""

import json
import math
import os
import re

W_GHIDRA = 1.0
W_CALLSITE = 1.0
W_PROLOGUE = 1.5
_EPS = 1e-6


def load_model(path=None):
    if path is None:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "..", "..", "inference",
                            "round3-ml-model.json")
        path = os.path.normpath(path)
    with open(path) as fh:
        return json.load(fh)


def name_tokens(name):
    toks = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name or ""):
        if not chunk:
            continue
        for piece in re.split(
                r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"
                r"|(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])",
                chunk):
            if piece:
                toks.append(piece.lower())
    return toks


def predict_argc(model, feat):
    """feat: dict with keys tokens, ghidra_nargs (-1 if absent),
    cs_mode (-1 if absent), prologue (-1 if absent).
    Returns the predicted argc class (0..9, 9 = '9+')."""
    classes = [int(c) for c in model["classes"]]
    vocab = set(model["vocab"])
    token_logprob = model["token_logprob"]
    scores = {}
    for c in classes:
        s = model["log_prior"][str(c)]
        lp = token_logprob[str(c)]
        for t in set(feat.get("tokens") or []):
            if t in vocab:
                s += lp.get(t, math.log(_EPS))
        scores[c] = s
    for table_key, feat_key, weight in (
            ("p_argc_given_ghidra_nargs", "ghidra_nargs", W_GHIDRA),
            ("p_argc_given_callsite_nargs", "cs_mode", W_CALLSITE),
            ("p_argc_given_prologue_nargs", "prologue", W_PROLOGUE)):
        val = feat.get(feat_key, -1)
        if val is None or val < 0:
            continue
        table = model.get(table_key, {}).get(str(int(val)))
        if not table:
            continue
        for c in classes:
            p = table.get(str(c), 0.0)
            scores[c] += weight * math.log(max(p, _EPS))
    return max(scores, key=lambda c: scores[c])


def predict_argc_proba(model, feat):
    """Softmax over the same scores; returns {class: prob}."""
    classes = [int(c) for c in model["classes"]]
    vocab = set(model["vocab"])
    token_logprob = model["token_logprob"]
    scores = {}
    for c in classes:
        s = model["log_prior"][str(c)]
        lp = token_logprob[str(c)]
        for t in set(feat.get("tokens") or []):
            if t in vocab:
                s += lp.get(t, math.log(_EPS))
        scores[c] = s
    for table_key, feat_key, weight in (
            ("p_argc_given_ghidra_nargs", "ghidra_nargs", W_GHIDRA),
            ("p_argc_given_callsite_nargs", "cs_mode", W_CALLSITE),
            ("p_argc_given_prologue_nargs", "prologue", W_PROLOGUE)):
        val = feat.get(feat_key, -1)
        if val is None or val < 0:
            continue
        table = model.get(table_key, {}).get(str(int(val)))
        if not table:
            continue
        for c in classes:
            p = table.get(str(c), 0.0)
            scores[c] += weight * math.log(max(p, _EPS))
    mx = max(scores.values())
    exps = {c: math.exp(scores[c] - mx) for c in classes}
    tot = sum(exps.values())
    return {c: exps[c] / tot for c in classes}


def predict_arg_kind(model, feat, position):
    """'ptr' or 'scalar' for argument `position` (0-based)."""
    kinds = feat.get("ghidra_kinds") or []
    if position < len(kinds) and kinds[position] in (
            "ptr", "scalar", "unk"):
        rate = model.get("ghidra_kind_ptr_rate", {}).get(
            kinds[position], {}).get("ptr_rate")
        if rate is not None:
            return "ptr" if rate >= 0.5 else "scalar"
    rate = model.get("pos_ptr_rate", {}).get(
        str(position), {}).get("ptr_rate", 0.0)
    return "ptr" if rate >= 0.5 else "scalar"
