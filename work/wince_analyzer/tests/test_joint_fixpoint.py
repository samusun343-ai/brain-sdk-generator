"""Tests for the joint fixpoint engine (wince_analyzer.extract.joint_fixpoint).

Round 27: a frozen record carrying the fresh engine's no-evidence
placeholder return (`void *`, sig_source "unknown" -- e.g. a round-10
kcall record whose argc was measured live but whose return was never
determined) must NOT contribute a definite "ptr" return kind. Its
twin filed `void` would otherwise be held for a spurious
"ret-kind void-vs-nonvoid" conflict.
"""
import json

from wince_analyzer.extract import joint_fixpoint as JF


def _rec(proto, conf, source="inferred", evidence=None):
    return {"prototype": proto, "sig_confidence": conf,
            "sig_source": source, "sig_evidence": list(evidence or [])}


def test_placeholder_void_star_return_is_not_ptr_kind():
    # Frozen twin: argc measured live (kcall), return never determined.
    index = {
        ("k.coredll.dll", "NotifyWinUserSystem"): _rec(
            "void *NotifyWinUserSystem(DWORD a0);", "medium",
            source="unknown",
            evidence=["round10:kcall-argtype-not-determined",
                      "v5:source:round10:kcall-live"]),
        ("coredll.dll", "NotifyWinUserSystem"): _rec(
            "void NotifyWinUserSystem(DWORD a0);", "low",
            evidence=["ir:function-retval-written:call",
                      "ir:context-retuse-ignored:3",
                      "ghidra:disagree"]),
    }
    data = {"round8": {"targets": {
        "coredll.dll!NotifyWinUserSystem": {
            "n_sites": 4, "setup_argc_hist": {"1": 4},
            "modal_setup_argc": 1, "modal_agree": 1.0,
            "hint_slot_frac": {}}}},
        "round8_sites": [
            {"module": "coredll.dll", "export": "NotifyWinUserSystem",
             "caller": "m%d.dll" % i, "setup_argc": 1}
            for i in range(4)],
        "v5": {"targets": {}},
        "callsites": {"sites": []},
        "ordinal_map": {}}
    graph = JF.build_graph(index, {}, data)
    states, _stats = JF._init_states(index, graph, data)
    twin = states[("k.coredll.dll", "NotifyWinUserSystem")]
    assert twin.ret_kind == "unknown"
    # Apply the twin edge (as joint_solve would), then decide.
    JF._apply_edge(states, index,
                   ("k.coredll.dll", "NotifyWinUserSystem"),
                   ("coredll.dll", "NotifyWinUserSystem"), "twin", {})
    new_rec, entry, held = JF._decide(
        ("coredll.dll", "NotifyWinUserSystem"),
        index[("coredll.dll", "NotifyWinUserSystem")],
        states[("coredll.dll", "NotifyWinUserSystem")],
        index, graph, data)
    # The twin edge must have run without a ret-kind conflict; the
    # low record promotes on twin (anchored) + caller (4 sites).
    assert held is None, held
    assert new_rec["sig_confidence"] == "medium"
    assert entry["new_prototype"] == \
        "void NotifyWinUserSystem(DWORD a0);"


def test_genuine_ptr_return_still_conflicts_with_void():
    # Control: a frozen twin with a GENUINE pointer return (source
    # inferred, e.g. LPVOID) still blocks a void-filed twin.
    index = {
        ("k.coredll.dll", "SomeFn"): _rec(
            "LPVOID SomeFn(DWORD a0);", "medium",
            evidence=["owncode:prologue-1args"]),
        ("coredll.dll", "SomeFn"): _rec(
            "void SomeFn(DWORD a0);", "low", evidence=[]),
    }
    data = {"round8": {"targets": {}}, "round8_sites": [],
            "v5": {"targets": {}}, "callsites": {"sites": []},
            "ordinal_map": {}}
    graph = JF.build_graph(index, {}, data)
    states, _stats = JF._init_states(index, graph, data)
    assert states[("k.coredll.dll", "SomeFn")].ret_kind == "ptr"
    # Drive the twin edge then decide: the conflict must survive.
    JF._apply_edge(states, index,
                   ("k.coredll.dll", "SomeFn"),
                   ("coredll.dll", "SomeFn"), "twin", {})
    _new, _entry, held = JF._decide(
        ("coredll.dll", "SomeFn"),
        index[("coredll.dll", "SomeFn")],
        states[("coredll.dll", "SomeFn")],
        index, graph, data)
    assert held == "ret-kind void-vs-nonvoid"


def test_dword_placeholder_without_return_evidence_is_unknown():
    # DismountPartition shape: the frozen twin's DWORD return came
    # from an argc correction (dword_placeholder), not a return
    # measurement -- no return-evidence tag survives -- so its kind
    # is unknown and it must not veto the low twin's filed void.
    index = {
        ("k.coredll.dll", "DismountPartition"): _rec(
            "DWORD DismountPartition(DWORD a0);", "medium",
            evidence=["owncode:prologue-1args", "ghidra:agree",
                      "ghidra:decompile-ok"]),
        ("coredll.dll", "DismountPartition"): _rec(
            "void DismountPartition(DWORD a0);", "low",
            evidence=["owncode:thunk-kernel", "owncode:no-retval",
                      "ir:function-retval-written:call",
                      "ir:context-retuse-ignored:2",
                      "ghidra:disagree"]),
    }
    data = {"round8": {"targets": {
        "coredll.dll!DismountPartition": {
            "n_sites": 3, "setup_argc_hist": {"1": 3},
            "modal_setup_argc": 1, "modal_agree": 1.0,
            "hint_slot_frac": {}}}},
        "round8_sites": [
            {"module": "coredll.dll", "export": "DismountPartition",
             "caller": "m%d.dll" % i, "setup_argc": 1}
            for i in range(3)],
        "v5": {"targets": {}},
        "callsites": {"sites": []},
        "ordinal_map": {}}
    graph = JF.build_graph(index, {}, data)
    states, _stats = JF._init_states(index, graph, data)
    assert states[("k.coredll.dll", "DismountPartition")].ret_kind == \
        "unknown"
    JF._apply_edge(states, index,
                   ("k.coredll.dll", "DismountPartition"),
                   ("coredll.dll", "DismountPartition"), "twin", {})
    new_rec, entry, held = JF._decide(
        ("coredll.dll", "DismountPartition"),
        index[("coredll.dll", "DismountPartition")],
        states[("coredll.dll", "DismountPartition")],
        index, graph, data)
    assert held is None, held
    assert new_rec["sig_confidence"] == "medium"
    # The filed void return is kept: the twin never measured one.
    assert entry["new_prototype"] == \
        "void DismountPartition(DWORD a0);"


def test_dword_with_return_evidence_keeps_int_kind():
    # A frozen DWORD return WITH return-measurement evidence (here
    # callers store the value) is a measurement, not a placeholder.
    index = {
        ("k.coredll.dll", "SomeFn"): _rec(
            "DWORD SomeFn(DWORD a0);", "medium",
            evidence=["owncode:prologue-1args", "retval:stored"]),
    }
    data = {"round8": {"targets": {}}, "round8_sites": [],
            "v5": {"targets": {}}, "callsites": {"sites": []},
            "ordinal_map": {}}
    graph = JF.build_graph(index, {}, data)
    states, _stats = JF._init_states(index, graph, data)
    assert states[("k.coredll.dll", "SomeFn")].ret_kind == "int"
