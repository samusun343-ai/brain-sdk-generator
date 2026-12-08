"""Tests for the naming / readability engine (SPEC work/naming/SPEC.md).

SYNTHETIC fixtures only: every record below is hand-made, with
invented function names (SynthAlpha, SynthBeta, ...) and invented
evidence tags. Nothing comes from any device image, and no real
export name, prototype, or evidence tag from the inference file is
used here. The tests pin SPEC behaviour:

- each type-kind is derived from its defining evidence, and only
  from that evidence (deref -> buffer, strptr -> string, typed
  callarg -> handle, count-after-pointer -> count/size, small
  consts -> flags/bool, arith/read -> int/uint);
- each evidence pattern is honoured (deref/read/arith/retval/
  callsite-agree/ghidra-agree/ghidra-disagree);
- unknown records keep placeholders -- a kind is NEVER invented;
- forwarders are classified from their own evidence, with the
  forwarder relation recorded, not by copying a target;
- zero-arg functions pass through;
- BOTH conventions produce valid, distinct output from the same
  evidence analysis;
- the honesty rule: every generated name carries a GENERATED
  evidence comment, and every GUESS says what is guessed;
- v3:dict-confirmed records are returned UNCHANGED (pending user
  decision) and are never re-derived;
- the engine never loads the retired dictionary.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.naming import engine as N  # noqa: E402


def rec(proto, confidence="medium", evidence=None, ghidra=None,
        source="inferred"):
    r = {"prototype": proto, "sig_confidence": confidence,
         "sig_evidence": list(evidence or []), "sig_source": source}
    if ghidra is not None:
        r["ghidra_prototype"] = ghidra
    return r


class TestParseAndMap(unittest.TestCase):
    def test_parse_plain(self):
        ret, params, name = N.parse_prototype(
            "DWORD SynthFoo(DWORD a0, LPVOID a1);")
        self.assertEqual(ret, "DWORD")
        self.assertEqual(name, "SynthFoo")
        self.assertEqual(params, [("DWORD", "a0"), ("LPVOID", "a1")])

    def test_parse_void_and_pointer_return(self):
        ret, params, name = N.parse_prototype("void *SynthBar(void);")
        self.assertEqual(ret, "void *")
        self.assertEqual(params, [])
        ret, params, name = N.parse_prototype(
            "struct hostent *SynthBaz(DWORD a0);")
        self.assertEqual(ret, "struct hostent *")

    def test_parse_ghidra_prototype_with_semicolon(self):
        # Ghidra prototypes carry a trailing ';' and undefinedN types.
        ret, params, name = N.parse_prototype(
            "bool SynthQux(undefined4 param_1, int *param_2);")
        self.assertEqual(ret, "bool")
        self.assertEqual([t for t, _ in params],
                         ["undefined4", "int *"])

    def test_parse_varargs(self):
        ret, params, name = N.parse_prototype(
            "DWORD SynthVar(DWORD a0, ...);")
        self.assertEqual(params[1], ("...", "..."))

    def test_varargs_renders_once_not_doubled(self):
        # SPEC §5.3: "..." passes through unchanged. The varargs
        # ParamNaming carries ("...", "...") as (ctype, name), so
        # the generic "ctype name" join would emit "... ..." --
        # invalid C that would not compile (found wiring the
        # engine into the kit generator: coredll wsprintfW).
        r = rec("int SynthVar(DWORD a0, DWORD a1, ...);", evidence=[])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.prototype,
                         "int SynthVar(DWORD a0, DWORD a1, ...);")
        self.assertNotIn("... ...", n.prototype)

    def test_glued_pointer_return_is_spaced(self):
        # "void* Name(...)" (the generator's unknown placeholder
        # spelling) must render as "void *Name(...)", not
        # "void*Name(...)" -- the glued form makes the return type
        # look like part of the name token, and a sanitiser would
        # eat the return type with it (found wiring the engine
        # into the kit generator: every unknown export lost its
        # "void*").
        ret, _params, name = N.parse_prototype("void* SynthFn(void);")
        self.assertEqual(ret, "void *")
        self.assertEqual(name, "SynthFn")
        r = rec("void* SynthFn(void);", confidence="none",
                evidence=["no-evidence"], source="unknown")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.prototype, "void *SynthFn(void);")

    def test_parse_fp_param_keeps_declarator_whole(self):
        # An inline function-pointer parameter keeps its full text
        # as the type and its trailing declarator identifier as the
        # name (the name lives inside the (*name) slot).
        ret, params, name = N.parse_prototype(
            "DWORD SynthFp(DWORD a0, DWORD (*pfnCb)(DWORD, DWORD));")
        self.assertEqual(ret, "DWORD")
        self.assertEqual(params[1],
                         ("DWORD (*pfnCb)(DWORD, DWORD)", "pfnCb"))
        ret, params, name = N.parse_prototype(
            "void SynthFp2(void (*)(DWORD));")
        self.assertEqual(params, [("void (*)(DWORD)", "")])

    def test_parse_unparseable(self):
        self.assertEqual(N.parse_prototype("not a prototype"),
                         (None, [], None))

    def test_map_ghidra_types(self):
        self.assertEqual(N.map_ghidra_type("undefined4"), "DWORD")
        self.assertEqual(N.map_ghidra_type("undefined1"), "BYTE")
        self.assertEqual(N.map_ghidra_type("undefined2"), "WORD")
        self.assertEqual(N.map_ghidra_type("char *"), "LPSTR")
        self.assertEqual(N.map_ghidra_type("wchar_t *"), "LPWSTR")
        self.assertEqual(N.map_ghidra_type("int *"), "int *")
        self.assertEqual(N.map_ghidra_type("undefined4 *"), "LPDWORD")
        self.assertEqual(N.map_ghidra_type("void *"), "LPVOID")
        self.assertEqual(N.map_ghidra_type("size_t"), "DWORD")
        # Unmapped struct pointer falls back to the generic pointer.
        self.assertEqual(N.map_ghidra_type("ExoticStruct *"), "LPVOID")
        self.assertIsNone(N.map_ghidra_type("ExoticStruct"))


class TestKindsHungarian(unittest.TestCase):
    def test_string_from_strptr(self):
        r = rec("DWORD SynthStr(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:context-caller-r0-strptr:1"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer")
        self.assertEqual(n.params[0].name, "psz")
        self.assertEqual(n.params[0].ctype, "LPCTSTR")
        self.assertEqual(n.params[0].strength, "strong")

    def test_string_wide_from_ghidra(self):
        r = rec("DWORD SynthStr(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ghidra:agree", "ghidra:decompile-ok"],
                ghidra="undefined4 SynthStr(LPCWSTR param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer-wide")
        self.assertEqual(n.params[0].name, "pwsz")
        self.assertEqual(n.params[0].ctype, "LPCWSTR")

    def test_mutable_narrow_string_is_psz_not_pwsz(self):
        # A mutable LPSTR param is a NARROW string: the Hungarian
        # stem is "psz", not "pwsz" (the old table stem labelled
        # every mutable string wide, so 21 narrow LPSTR params
        # rendered e.g. "LPSTR pwsz" -- strcpy_s).
        r = rec("DWORD SynthStrN(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthStrN(LPSTR param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer-mutable")
        self.assertEqual(n.params[0].ctype, "LPSTR")
        self.assertEqual(n.params[0].name, "psz")
        self.assertEqual(n.prototype, "DWORD SynthStrN(LPSTR psz);")

    def test_mutable_narrow_string_from_input_type_is_psz(self):
        # Same rule via an already-typed input prototype (no Ghidra).
        r = rec("DWORD SynthStrN2(LPSTR a0);",
                evidence=["owncode:thunk-kernel"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer-mutable")
        self.assertEqual(n.params[0].name, "psz")
        self.assertEqual(n.prototype, "DWORD SynthStrN2(LPSTR psz);")

    def test_mutable_wide_string_stays_pwsz(self):
        # Control: a mutable LPWSTR param keeps "pwsz".
        r = rec("DWORD SynthStrW(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthStrW(LPWSTR param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer-mutable")
        self.assertEqual(n.params[0].ctype, "LPWSTR")
        self.assertEqual(n.params[0].name, "pwsz")
        self.assertEqual(n.prototype, "DWORD SynthStrW(LPWSTR pwsz);")

    def test_buffer_from_deref(self):
        r = rec("DWORD SynthBuf(DWORD a0, DWORD a1);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:function-dataflow-r0-deref",
                          "ir:function-dataflow-r1-read",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "buffer-pointer")
        self.assertEqual(n.params[0].name, "lpBuf")
        self.assertEqual(n.params[0].ctype, "LPVOID")
        self.assertEqual(n.params[0].strength, "strong")
        # Second arg: arith after a buffer -> count/size (GUESS unit).
        self.assertEqual(n.params[1].kind, "count-size")
        self.assertEqual(n.params[1].name, "cbBuf")
        self.assertEqual(n.params[1].strength, "guess")
        self.assertIn("GUESS", n.params[1].guess_note)

    def test_count_after_string_is_chars(self):
        r = rec("DWORD SynthStrLen(DWORD a0, DWORD a1);",
                evidence=["ir:context-caller-r0-strptr:1",
                          "ir:function-dataflow-r1-read",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[1].kind, "count-size-chars")
        self.assertEqual(n.params[1].name, "cchStr")

    def test_count_without_pointer_is_not_a_count(self):
        r = rec("DWORD SynthNum(DWORD a0, DWORD a1);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:function-dataflow-r1-read",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[1].kind, "int-uint")

    def test_handle_from_typed_callarg(self):
        r = rec("DWORD SynthHandle(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:context-dataflow-r0-callarg-ptr:HANDLE"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "handle")
        self.assertEqual(n.params[0].name, "h")
        self.assertEqual(n.params[0].ctype, "HANDLE")
        self.assertEqual(n.params[0].strength, "strong")

    def test_handle_hwnd_from_typed_callarg(self):
        r = rec("DWORD SynthWnd(DWORD a0);",
                evidence=["ir:context-dataflow-r0-callarg-ptr:HWND"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].name, "hWnd")
        self.assertEqual(n.params[0].ctype, "HWND")

    def test_handle_passthrough_is_plausible_guess(self):
        r = rec("DWORD SynthPass(DWORD a0);",
                evidence=["ir:function-dataflow-r0-nullcmp",
                          "ir:context-dataflow-r0-callarg"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "handle")
        self.assertEqual(n.params[0].strength, "plausible")
        self.assertIn("GUESS", n.params[0].guess_note.upper()
                      if n.params[0].guess_note else "guess")

    def test_generic_pointer_from_stackptr(self):
        r = rec("DWORD SynthPtr(DWORD a0);",
                evidence=["ir:context-caller-r0-stackptr:1"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")
        self.assertEqual(n.params[0].name, "pv")
        self.assertEqual(n.params[0].ctype, "LPVOID")

    def test_generic_pointer_from_nullcmp_only(self):
        r = rec("DWORD SynthNull(DWORD a0);",
                evidence=["ir:function-dataflow-r0-nullcmp"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")

    def test_out_pointer_from_ghidra_typedef(self):
        r = rec("DWORD SynthOut(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthOut(LPDWORD param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "out-pointer")
        self.assertEqual(n.params[0].name, "pdwOut")
        self.assertEqual(n.params[0].ctype, "LPDWORD")

    def test_callback_from_ghidra_func_type(self):
        r = rec("DWORD SynthCb(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthCb(_func_void_void_ptr param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "callback")
        self.assertEqual(n.params[0].name, "pfn")

    def test_flags_from_small_consts_with_arith(self):
        r = rec("DWORD SynthFlags(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:function-dataflow-r0-arith",
                          "ir:context-caller-r0-const:0:2",
                          "ir:context-caller-r0-const:4:1"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "flags")
        self.assertEqual(n.params[0].name, "dwFlags")
        self.assertEqual(n.params[0].strength, "guess")

    def test_bool_from_zero_one_consts(self):
        r = rec("DWORD SynthBool(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:context-caller-r0-const:0:2",
                          "ir:context-caller-r0-const:1:3"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "bool")
        self.assertEqual(n.params[0].name, "fValue")
        self.assertEqual(n.params[0].ctype, "BOOL")
        self.assertEqual(n.params[0].strength, "guess")

    def test_const_zero_does_not_beat_pointer(self):
        # const:0 may be a NULL pointer: deref wins over consts.
        r = rec("DWORD SynthNullPtr(DWORD a0);",
                evidence=["ir:function-dataflow-r0-deref",
                          "ir:context-caller-r0-const:0:2"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "buffer-pointer")

    def test_typed_callarg_lpvoid_is_pointer(self):
        r = rec("DWORD SynthCAP(DWORD a0);",
                evidence=["ir:context-dataflow-r0-callarg-ptr:LPVOID"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")
        self.assertEqual(n.params[0].ctype, "LPVOID")
        self.assertEqual(n.params[0].strength, "strong")

    def test_small_const_without_arith_is_int_value(self):
        r = rec("DWORD SynthConst(DWORD a0);",
                evidence=["ir:context-caller-r0-const:3:2"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "int-uint")
        self.assertEqual(n.params[0].strength, "plausible")

    def test_int_from_arith(self):
        r = rec("DWORD SynthInt(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read",
                          "ir:function-dataflow-r0-arith"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "int-uint")
        self.assertEqual(n.params[0].name, "dwVal")
        self.assertEqual(n.params[0].ctype, "DWORD")

    def test_int_from_ghidra_type(self):
        r = rec("DWORD SynthInt2(DWORD a0);",
                evidence=["ir:function-dataflow-r0-arith",
                          "ghidra:agree"],
                ghidra="int SynthInt2(int param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].ctype, "int")
        self.assertEqual(n.params[0].name, "nVal")

    def test_stack_arg_slot(self):
        # Arg 4 lives in stack0; its evidence uses the stack slot.
        r = rec("DWORD SynthStack(DWORD a0, DWORD a1, DWORD a2, "
                "DWORD a3, DWORD a4);",
                evidence=["ir:function-dataflow-stack0-deref"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[4].kind, "buffer-pointer")
        self.assertEqual(n.params[4].name, "lpBuf")
        for p in n.params[:4]:
            self.assertEqual(p.kind, "unknown")
            self.assertEqual(p.name, f"a{p.index}")

    def test_duplicate_kind_gets_suffix(self):
        r = rec("DWORD SynthTwo(DWORD a0, DWORD a1);",
                evidence=["ir:function-dataflow-r0-deref",
                          "ir:function-dataflow-r1-deref"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual([p.name for p in n.params], ["lpBuf", "lpBuf2"])

    def test_callsite_gap_prefix_stripped(self):
        r = rec("DWORD SynthGap(DWORD a0);",
                evidence=["callsite-gap:ir:context-caller-r0-strptr:1"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "string-pointer")

    def test_typed_input_type_drives_kind(self):
        # Already-typed params (e.g. from thunk propagation): the
        # type itself is the kind signal; name follows.
        r = rec("void SynthTyped(LPCRITICAL_SECTION a0, BOOL a1);",
                evidence=["owncode:thunk-kernel"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")
        self.assertEqual(n.params[0].ctype, "LPCRITICAL_SECTION")
        self.assertEqual(n.params[1].kind, "bool")
        self.assertEqual(n.params[1].ctype, "BOOL")

    def test_lpvoid_input_stays_a_pointer(self):
        # A declared LPVOID with only weak read evidence is a
        # generic pointer -- the read must not retype it as DWORD.
        r = rec("DWORD SynthPtr2(LPVOID a0);",
                evidence=["ir:function-dataflow-r0-read"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")
        self.assertEqual(n.params[0].ctype, "LPVOID")
        self.assertEqual(n.params[0].name, "pv")

    def test_pvoid_from_ghidra_maps_to_lpvoid(self):
        r = rec("DWORD SynthPvoid(DWORD a0);",
                evidence=["ghidra:name-matched"],
                ghidra="undefined4 SynthPvoid(PVOID param_1);")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "generic-pointer")
        self.assertEqual(n.params[0].ctype, "LPVOID")


class TestFunctionPointerParam(unittest.TestCase):
    """Inline function-pointer parameters: the name lives inside
    the (*name) slot, so the renderer must emit the declarator
    alone. The generic "ctype name" join printed it twice --
    "DWORD (*pfnCb)(DWORD, DWORD) pv" -- invalid C (found as a
    known limitation in the v4.1 report: zero prototypes carry
    one now, so no current output changed; the verifier's
    header-compile check would have caught it)."""

    def test_fp_param_renders_once_not_doubled(self):
        r = rec("DWORD SynthFp(DWORD a0, DWORD (*pfnCb)(DWORD, DWORD));",
                evidence=["ir:function-dataflow-r0-read"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[1].kind, "function-pointer")
        self.assertEqual(n.params[1].name, "pfn")
        self.assertEqual(n.params[1].ctype,
                         "DWORD (*pfn)(DWORD, DWORD)")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp(DWORD dwVal, "
                         "DWORD (*pfn)(DWORD, DWORD));")
        self.assertNotIn("pfnCb", n.prototype)
        self.assertNotIn(") pv", n.prototype)

    def test_fp_param_own_dialect_uses_callback_stem(self):
        r = rec("DWORD SynthFp(DWORD a0, DWORD (*pfnCb)(DWORD, DWORD));",
                evidence=["ir:function-dataflow-r0-read"])
        n = N.name_prototype(r, convention="own-dialect")
        self.assertEqual(n.params[1].name, "callback")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp(DWORD value, "
                         "DWORD (*callback)(DWORD, DWORD));")

    def test_fp_param_unnamed_declarator_gets_a_name(self):
        r = rec("void SynthFp2(void (*)(DWORD));",
                evidence=["ir:function-dataflow-r0-read"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "function-pointer")
        self.assertEqual(n.prototype,
                         "void SynthFp2(void (*pfn)(DWORD));")

    def test_two_fp_params_get_unique_names(self):
        r = rec("void SynthFp3(void (*)(DWORD), DWORD (*pfn2)(DWORD));",
                evidence=["ir:function-dataflow-r0-read"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual([p.name for p in n.params], ["pfn", "pfn2"])
        self.assertEqual(n.prototype,
                         "void SynthFp3(void (*pfn)(DWORD), "
                         "DWORD (*pfn2)(DWORD));")

    def test_fp_param_from_ghidra_declarator(self):
        # A usable Ghidra prototype carrying an inline fp
        # declarator on a DWORD placeholder param: previously the
        # type mapped to None and the callback evidence was lost
        # (the param stayed unknown/DWORD).
        r = rec("DWORD SynthFp4(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthFp4(void (*callback)(int));")
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "function-pointer")
        self.assertEqual(n.params[0].strength, "strong")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp4(void (*pfn)(int));")

    def test_fp_param_unknown_record_kept_without_doubling(self):
        # Pass-through path: no renaming runs, but the parsed
        # name is already inside the declarator -- it must still
        # render once.
        r = rec("DWORD SynthFp5(DWORD (*pfnCb)(DWORD, DWORD));",
                confidence="none", evidence=[], source="unknown")
        n = N.name_prototype(r)
        self.assertEqual(n.status, "unknown")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp5(DWORD (*pfnCb)(DWORD, DWORD));")

    def test_fp_param_pending_v3_kept_without_doubling(self):
        r = rec("DWORD SynthFp6(DWORD (*pfnCb)(DWORD));",
                confidence="high", evidence=["v3:dict-confirmed"])
        n = N.name_prototype(r)
        self.assertEqual(n.status, "pending-v3")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp6(DWORD (*pfnCb)(DWORD));")

    def test_fp_param_does_not_break_following_param(self):
        r = rec("DWORD SynthFp7(DWORD (*pfnCb)(DWORD), DWORD a1);",
                evidence=["ir:function-dataflow-r1-read",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r, convention="hungarian")
        self.assertEqual(n.params[0].kind, "function-pointer")
        self.assertEqual(n.params[1].kind, "int-uint")
        self.assertEqual(n.prototype,
                         "DWORD SynthFp7(DWORD (*pfn)(DWORD), "
                         "DWORD dwVal);")


class TestReturnKinds(unittest.TestCase):
    def test_void_from_no_retval(self):
        r = rec("void SynthVoid(DWORD a0);",
                evidence=["owncode:prologue-1args", "owncode:no-retval",
                          "ir:function-retval-not-written"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "void")
        self.assertEqual(n.return_kind, "void")

    def test_no_retval_does_not_beat_written_return(self):
        # Precedence (SPEC SS3, Phase B): a directly observed r0
        # write beats the own-code no-retval claim. The record
        # carries both; the function demonstrably writes r0, so
        # voidifying it would break callers that use the return
        # (coredll DefWindowProcW: the QEMU test app returns its
        # result, and the void declaration stopped it compiling).
        r = rec("LRESULT SynthDef(DWORD a0, DWORD a1);",
                evidence=["owncode:prologue-2args", "owncode:no-retval",
                          "ir:function-retval-written:call,const:0",
                          "retval:returned",
                          "ir:context-retuse-returned:3"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "LRESULT")
        self.assertNotEqual(n.return_kind, "void")

    def test_no_retval_does_not_beat_used_return(self):
        # Callers consuming the return also beat the no-retval
        # claim, even with no IR written tag: a returned value
        # exists to be consumed.
        r = rec("DWORD SynthUsed(DWORD a0);",
                evidence=["owncode:prologue-1args", "owncode:no-retval",
                          "retval:returned"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_ignored_return_does_not_block_void(self):
        # "Ignored" retuse is NOT consumption: a return nobody
        # uses is consistent with void.
        r = rec("DWORD SynthIgnored(DWORD a0);",
                evidence=["owncode:prologue-1args", "owncode:no-retval",
                          "ir:context-retuse-ignored:3"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "void")

    def test_void_still_applies_without_positive_evidence(self):
        # No written tag, no return-use evidence: the SPEC SS3
        # void reading stands.
        r = rec("DWORD SynthVoidish(DWORD a0);",
                evidence=["owncode:prologue-1args", "owncode:no-retval"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "void")

    def test_bool_from_const_zero_one_written(self):
        r = rec("DWORD SynthRet(DWORD a0);",
                evidence=["ir:function-retval-written:const:0,const:1"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "BOOL")
        self.assertEqual(n.return_kind, "bool")

    def test_pointer_return_from_checked_null_and_stored(self):
        r = rec("DWORD SynthRetPtr(DWORD a0);",
                evidence=["ir:function-retval-written:call",
                          "retval:checked-null", "retval:stored"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "LPVOID")
        self.assertEqual(n.return_kind, "pointer")

    def test_handle_return_from_ghidra(self):
        r = rec("DWORD SynthRetH(DWORD a0);",
                evidence=["ir:function-retval-written:call",
                          "retval:checked-null", "retval:returned",
                          "ghidra:agree"],
                ghidra="HANDLE SynthRetH(void);")
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "HANDLE")
        self.assertIn(n.return_kind, ("handle-or-pointer", "handle"))

    def test_unknown_return_kept(self):
        r = rec("DWORD SynthRetU(DWORD a0);",
                evidence=["ir:function-retval-written:unknown"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")

    def test_pointer_return_from_checked_null_and_stored_no_written(self):
        # Even with no retval-written tag, callers null-checking AND
        # storing the return is pointer-like evidence (plausible:
        # CMP r0,#0 also matches a BOOL FALSE check).
        r = rec("DWORD SynthRetP(DWORD a0);",
                evidence=["retval:checked-null", "retval:returned"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "LPVOID")
        self.assertEqual(n.return_kind, "pointer")


class TestGhidraVoidRule6(unittest.TestCase):
    """Round 18: naming rule 6 -- a Ghidra void is a decompiler
    absence-inference, the weakest void claim in the engine, and
    it loses to (a) live return-use evidence and (b) a typed
    filed return. SPEC SS3 already said a used return cannot be
    void; the old code only honoured return-use when BOTH
    checked-null AND stored/returned were present (the pointer
    branch), so a single clue fell through to the Ghidra-void
    branch and the function was voidified although its return is
    demonstrably used. All fixtures are synthetic; the motivating
    real records are the round-17 D1 held set (single-clue
    retval:stored / returned / checked-null) and e_f_opt_wdirlock
    (filed int, Ghidra void)."""

    def _void_ghidra(self, proto, evidence):
        return rec(proto, evidence=evidence,
                   ghidra="void SynthR6(void);")

    def test_single_stored_clue_blocks_ghidra_void(self):
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);", ["retval:stored"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")
        self.assertIn("retval:stored", n.return_evidence)

    def test_single_returned_clue_blocks_ghidra_void(self):
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);", ["retval:returned"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_single_checked_null_clue_blocks_ghidra_void(self):
        # A null check alone does not say WHAT the return is (the
        # pointer branch needs checked-null AND stored/returned),
        # but it proves there IS a return: void is wrong.
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);", ["retval:checked-null"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_single_ir_retuse_clue_blocks_ghidra_void(self):
        # IR spellings of the same observation, one clue each.
        for tag in ("ir:context-retuse-stored:2",
                    "ir:context-retuse-returned:1",
                    "ir:context-retuse-nullcmp:3",
                    "ir:context-retuse-moved:1",
                    "ir:context-retuse-used-ptr:1",
                    "ir:context-retuse-arith:2",
                    "ir:context-retuse-checked-neg1:1",
                    "ir:context-retuse-deref:1"):
            with self.subTest(tag=tag):
                r = self._void_ghidra(
                    "DWORD SynthR6(DWORD a0);", [tag])
                n = N.name_prototype(r)
                self.assertEqual(n.return_type, "DWORD", tag)
                self.assertNotEqual(n.return_kind, "void", tag)

    def test_callsite_gap_retuse_blocks_ghidra_void(self):
        # The callsite-gap: prefix must be stripped first: the
        # inner tag is the same evidence (SPEC SS2).
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);",
            ["callsite-gap:ir:context-retuse-returned:2"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_nand_retuse_blocks_ghidra_void(self):
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);", ["nand:retval:stored"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_retuse_beats_no_retval_and_ghidra_void_together(self):
        # Both void claims present (own-code scan + decompiler)
        # and one live use-clue: the use wins over both.
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);",
            ["owncode:no-retval", "retval:stored"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_typed_filed_return_blocks_ghidra_void(self):
        # The wdirlock pattern: filed int (a live-test correction,
        # not the DWORD placeholder) survives Ghidra void with no
        # return-use tag at all.
        for proto, want in (("int SynthR6(DWORD a0, DWORD a1, DWORD a2);",
                             "int"),
                            ("BOOL SynthR6(DWORD a0);", "BOOL"),
                            ("HANDLE SynthR6(void);", "HANDLE"),
                            ("LPVOID SynthR6(void);", "LPVOID")):
            with self.subTest(proto=proto):
                r = self._void_ghidra(proto, ["callsites:1-agree"])
                n = N.name_prototype(r)
                self.assertEqual(n.return_type, want, proto)
                self.assertNotEqual(n.return_kind, "void", proto)

    def test_ghidra_void_still_applies_to_placeholder(self):
        # The 34 neutral D1 records: Ghidra void, DWORD
        # placeholder, no positive return evidence -- void stands.
        r = self._void_ghidra(
            "DWORD SynthR6(void);", ["callsites:1-agree"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "void")
        self.assertEqual(n.return_kind, "void")

    def test_ignored_retuse_does_not_block_ghidra_void(self):
        r = self._void_ghidra(
            "DWORD SynthR6(DWORD a0);",
            ["ir:context-retuse-ignored:5"])
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "void")
        self.assertEqual(n.return_kind, "void")

    def test_ghidra_void_with_disagree_is_unusable(self):
        # Disagreeing Ghidra is never a clue in either direction:
        # the stored void is ignored and the DWORD placeholder
        # is kept (pre-existing behaviour, pinned here so the
        # rule-6 fix is not mistaken for a disagree change).
        r = rec("DWORD SynthR6(void);",
                evidence=["retval:stored", "ghidra:disagree"],
                ghidra="void SynthR6(void);")
        n = N.name_prototype(r)
        self.assertEqual(n.return_type, "DWORD")
        self.assertNotEqual(n.return_kind, "void")

    def test_positive_return_use_helper(self):
        self.assertEqual(
            N._positive_return_use(["retval:stored"]), ["retval:stored"])
        self.assertEqual(
            N._positive_return_use(["ir:context-retuse-ignored:3"]), [])
        self.assertEqual(
            N._positive_return_use(
                ["callsite-gap:ir:context-retuse-stored:1"]),
            ["callsite-gap:ir:context-retuse-stored:1"])
        self.assertEqual(
            N._positive_return_use(["nand:retval:returned"]),
            ["nand:retval:returned"])
        # Ignored alongside a positive clue does not cancel it.
        self.assertEqual(
            N._positive_return_use(["ir:context-retuse-ignored:2",
                                    "ir:context-retuse-returned:1"]),
            ["ir:context-retuse-returned:1"])


class TestGhidraAgreement(unittest.TestCase):
    def test_ghidra_agree_types_used(self):
        r = rec("DWORD SynthGA(DWORD a0);",
                evidence=["ghidra:agree"],
                ghidra="undefined4 SynthGA(LPCWSTR param_1);")
        n = N.name_prototype(r)
        self.assertEqual(n.params[0].kind, "string-pointer-wide")

    def test_ghidra_disagree_types_ignored(self):
        # Ghidra says LPCWSTR, IR says deref-with-arith: the
        # disagreeing Ghidra type must NOT drive the kind.
        r = rec("DWORD SynthGD(DWORD a0);",
                evidence=["ir:function-dataflow-r0-deref",
                          "ghidra:disagree"],
                ghidra="undefined4 SynthGD(LPCWSTR param_1);")
        n = N.name_prototype(r)
        self.assertEqual(n.params[0].kind, "buffer-pointer")
        self.assertNotEqual(n.params[0].ctype, "LPCWSTR")
        self.assertIn("ghidra:disagree", n.evidence)

    def test_ghidra_disagree_arity_mismatch_ignored(self):
        r = rec("DWORD SynthGM(DWORD a0);",
                evidence=["ir:function-dataflow-r0-read", "ghidra:agree"],
                ghidra="undefined4 SynthGM(LPCWSTR param_1, "
                       "int param_2, int param_3);")
        n = N.name_prototype(r)
        # Arity differs (3 vs 1): per-arg alignment unsafe, so the
        # Ghidra LPCWSTR must NOT make this a string pointer; the
        # bare read falls back to int/uint.
        self.assertEqual(n.params[0].kind, "int-uint")
        self.assertNotEqual(n.params[0].ctype, "LPCWSTR")


class TestUnknownForwarderZeroArg(unittest.TestCase):
    def test_unknown_record_kept_as_placeholder(self):
        r = rec("void *SynthUnk(void);", confidence="none",
                evidence=[], source="unknown")
        n = N.name_prototype(r)
        self.assertEqual(n.status, "unknown")
        self.assertEqual(n.prototype, "void *SynthUnk(void);")
        # Placeholder comment: it says the prototype is kept
        # as-is and points at the §6.3 evidence line above -- it
        # must NOT claim "no device evidence" (an unknown-source
        # record can still carry evidence).
        comment = n.format_comment()
        self.assertIn("placeholder prototype kept as-is", comment)
        self.assertIn("device evidence, if any, is listed above",
                      comment)
        self.assertNotIn("no device evidence", comment)

    def test_no_evidence_args_stay_placeholders(self):
        # Arity evidence only (prologue + callsites agree): the
        # engine knows there are 2 args but nothing about them.
        r = rec("DWORD SynthBare(DWORD a0, DWORD a1);",
                evidence=["owncode:prologue-2args", "callsites:5-agree"])
        n = N.name_prototype(r)
        self.assertEqual([p.name for p in n.params], ["a0", "a1"])
        self.assertTrue(all(p.kind == "unknown" for p in n.params))
        self.assertEqual(n.prototype,
                         "DWORD SynthBare(DWORD a0, DWORD a1);")

    def test_zero_arg(self):
        r = rec("DWORD SynthZero(void);",
                evidence=["owncode:prologue-0args"])
        n = N.name_prototype(r)
        self.assertEqual(n.prototype, "DWORD SynthZero(void);")
        self.assertEqual(n.params, [])

    def test_forwarder_uses_own_evidence(self):
        r = rec("DWORD SynthFwd(DWORD a0);",
                evidence=["forwarder:SYNTHDLL.SynthTarget",
                          "prop:forwarder:synthdll.dll!SynthTarget",
                          "ir:function-dataflow-r0-deref"])
        n = N.name_prototype(r)
        self.assertEqual(n.params[0].kind, "buffer-pointer")
        self.assertIn("forwarder:SYNTHDLL.SynthTarget", n.evidence)

    def test_thunk_of_uses_own_evidence(self):
        r = rec("DWORD SynthThunk(DWORD a0, DWORD a1);",
                evidence=["prop:thunk-of:synthdll.dll!SynthTarget",
                          "ir:function-dataflow-r0-deref",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r)
        self.assertEqual(n.params[0].kind, "buffer-pointer")
        self.assertEqual(n.params[1].kind, "count-size")


class TestPendingV3(unittest.TestCase):
    def test_pending_v3_returned_unchanged(self):
        r = rec("DWORD SynthFrozen(LPCWSTR lpFileName, DWORD dwAccess);",
                confidence="high",
                evidence=["owncode:prologue-2args", "callsites:16-agree",
                          "v3:dict-confirmed", "ghidra:agree"])
        n = N.name_prototype(r, convention="own-dialect")
        self.assertEqual(n.status, "pending-v3")
        self.assertEqual(n.prototype,
                         "DWORD SynthFrozen(LPCWSTR lpFileName, "
                         "DWORD dwAccess);")
        self.assertIn("NAMING-PENDING", n.format_comment())
        self.assertTrue(N.is_pending_v3(r))

    def test_pending_v3_not_rederived_in_either_convention(self):
        r = rec("DWORD SynthFrozen2(DWORD a0);",
                evidence=["v3:dict-confirmed"])
        for conv in N.CONVENTIONS:
            n = N.name_prototype(r, convention=conv)
            self.assertEqual(n.status, "pending-v3")
            self.assertEqual(n.prototype, "DWORD SynthFrozen2(DWORD a0);")


class TestConventions(unittest.TestCase):
    def test_both_conventions_valid_and_distinct(self):
        r = rec("DWORD SynthBoth(DWORD a0, DWORD a1, DWORD a2);",
                evidence=["ir:context-caller-r0-strptr:1",
                          "ir:function-dataflow-r1-deref",
                          "ir:function-dataflow-r2-read",
                          "ir:function-dataflow-r2-arith"])
        hu = N.name_prototype(r, convention="hungarian")
        ow = N.name_prototype(r, convention="own-dialect")
        # Same kinds, different labels.
        self.assertEqual([p.kind for p in hu.params],
                         [p.kind for p in ow.params])
        self.assertEqual([p.name for p in hu.params],
                         ["psz", "lpBuf", "cbBuf"])
        self.assertEqual([p.name for p in ow.params],
                         ["str", "buf", "buf_len"])
        self.assertEqual(hu.prototype,
                         "DWORD SynthBoth(LPCTSTR psz, LPVOID lpBuf, "
                         "DWORD cbBuf);")
        self.assertEqual(ow.prototype,
                         "DWORD SynthBoth(LPCTSTR str, LPVOID buf, "
                         "DWORD buf_len);")

    def test_unknown_convention_rejected(self):
        with self.assertRaises(ValueError):
            N.name_prototype(rec("DWORD SynthX(DWORD a0);"),
                             convention="klingon")

    def test_handle_stems_differ_by_convention(self):
        r = rec("DWORD SynthH(DWORD a0);",
                evidence=["ir:context-dataflow-r0-callarg-ptr:HWND"])
        hu = N.name_prototype(r, convention="hungarian")
        ow = N.name_prototype(r, convention="own-dialect")
        self.assertEqual(hu.params[0].name, "hWnd")
        self.assertEqual(ow.params[0].name, "wnd")
        self.assertEqual(hu.params[0].ctype, ow.params[0].ctype)

    def test_name_all_covers_every_record(self):
        inference = {
            "synthalpha.dll": {
                "SynthA": rec("DWORD SynthA(DWORD a0);",
                              evidence=["ir:function-dataflow-r0-deref"]),
                "SynthB": rec("void *SynthB(void);", confidence="none",
                              evidence=[], source="unknown"),
            },
            "synthbeta.dll": {
                "SynthC": rec("DWORD SynthC(void);", evidence=[]),
            },
        }
        out = N.name_all(inference, convention="own-dialect")
        self.assertEqual(len(out), 2)
        self.assertEqual(len(out["synthalpha.dll"]), 2)
        self.assertEqual(out["synthalpha.dll"]["SynthA"].params[0].name,
                         "buf")
        self.assertEqual(out["synthalpha.dll"]["SynthB"].status, "unknown")
        self.assertEqual(out["synthbeta.dll"]["SynthC"].prototype,
                         "DWORD SynthC(void);")


class TestHonestyRule(unittest.TestCase):
    def test_every_generated_name_has_generated_comment(self):
        r = rec("DWORD SynthHonest(DWORD a0, DWORD a1);",
                evidence=["ir:function-dataflow-r0-deref",
                          "ir:function-dataflow-r1-arith"])
        for conv in N.CONVENTIONS:
            n = N.name_prototype(r, convention=conv)
            comment = n.format_comment()
            self.assertIn("NAMING-GENERATED", comment)
            self.assertIn("NOT documented", comment)
            # Every renamed parameter is cited with its evidence.
            for p in n.params:
                if p.kind != "unknown":
                    self.assertIn(f"a{p.index} -> {p.name}", comment)
                    self.assertTrue(p.evidence,
                                    f"{p.name} has no cited evidence")

    def test_guess_says_what_is_guessed(self):
        r = rec("DWORD SynthGuess(DWORD a0, DWORD a1);",
                evidence=["ir:function-dataflow-r0-deref",
                          "ir:function-dataflow-r1-arith"])
        n = N.name_prototype(r)
        self.assertIn("GUESS", n.format_comment())
        self.assertIn("GUESS", n.params[1].guess_note)

    def test_placeholder_comment_says_kind_not_invented(self):
        r = rec("DWORD SynthPlain(DWORD a0);",
                evidence=["owncode:prologue-1args"])
        n = N.name_prototype(r)
        self.assertIn("kind NOT invented", n.format_comment())

    def test_unparseable_kept_as_is(self):
        n = N.name_prototype({"prototype": "garbage {{{",
                              "sig_confidence": "low",
                              "sig_evidence": ["owncode:prologue-1args"],
                              "sig_source": "inferred"})
        self.assertEqual(n.status, "unparseable")
        self.assertEqual(n.prototype, "garbage {{{")


class TestNoDictionary(unittest.TestCase):
    def test_engine_source_loads_no_dictionary(self):
        import pathlib
        src = pathlib.Path(N.__file__).read_text(encoding="utf-8")
        self.assertNotIn("sigdb", src)
        self.assertNotIn("import json as _dict", src)

    def test_engine_works_without_any_dictionary_input(self):
        # name_prototype takes only the record; there is no
        # dictionary argument, file, or global to consult.
        r = rec("DWORD SynthNoDict(DWORD a0);",
                evidence=["ir:function-dataflow-r0-deref"])
        n = N.name_prototype(r)
        self.assertEqual(n.params[0].kind, "buffer-pointer")


if __name__ == "__main__":
    unittest.main()
