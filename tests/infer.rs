// Stage 5 (inference body) unit tests. The full-image golden
// comparison against py-infer-sig.json (diff 0, usable 3,648)
// is the stage gate; these pin the small pure helpers.
use std::collections::BTreeMap;
use wince_core::infer::{dword_count, infer_signatures, norm_type};
use wince_core::joint::r6c_parse_prototype;
use wince_core::model::{parse_prototype, Json};

#[test]
fn prototype_parsing_forms() {
    let (ret, types, argc) = parse_prototype("DWORD Foo(LPVOID a0, DWORD a1)");
    assert_eq!(ret.as_deref(), Some("DWORD"));
    assert_eq!(types, vec!["LPVOID", "DWORD"]);
    assert_eq!(argc, Some(2));
    let (_, types, argc) = parse_prototype("void Bar(...)");
    assert_eq!(types, vec!["..."]);
    assert_eq!(argc, Some(1)); // filed_argc maps variadic to None
    let (ret, types, name) = r6c_parse_prototype(Some("void * Baz(DWORD a0);")).unwrap();
    assert_eq!(ret, "void *");
    assert_eq!(types, vec!["DWORD"]);
    assert_eq!(name, "Baz");
    assert!(r6c_parse_prototype(None).is_none());
    assert!(r6c_parse_prototype(Some("not a prototype")).is_none());
}

#[test]
fn type_normalization() {
    assert_eq!(norm_type("const DWORD *"), "DWORD");
    assert_eq!(norm_type("LPVOID"), "LPVOID");
    assert_eq!(dword_count(&["DWORD".into(), "double".into()]), 3);
}

#[test]
fn infer_signatures_empty_and_stub() {
    let analysis = Json::parse(
        r#"{"module":"x.dll","exports":[{"key":"Foo","name":"Foo","ordinal":1,"rva":4096,"forwarder":null}],
            "owncode":{"Foo":{"is_stub":true,"argc":null,"returns_value":false}},
            "callsites":[],"thunk_map":{},"pdb":null,"n_funcs":1}"#,
    )
    .unwrap();
    let results = infer_signatures(&[analysis], &BTreeMap::new(), Some((6, 0)));
    let entry = results
        .get("x.dll")
        .and_then(|m| m.get("Foo"))
        .expect("Foo entry");
    assert!(entry.get("prototype").and_then(|v| v.as_str()).is_some());
}

#[test]
fn string_refinement_thresholds() {
    use wince_core::infer::string_refinement;
    let counts = |pairs: &[(&str, i64)]| -> BTreeMap<String, i64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    };
    // Specific string evidence swamped by generic addresses.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 62), ("LPWSTR", 13)])),
        Some("LPWSTR")
    );
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 53), ("LPSTR", 4)])),
        Some("LPSTR")
    );
    // Incidental string address to a generic buffer: below floor.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 157), ("LPWSTR", 2)])),
        None
    );
    // A single string site among a handful of address sites is
    // specific evidence; among thousands it is incidental.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 3), ("LPWSTR", 1)])),
        Some("LPWSTR")
    );
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 5184), ("LPSTR", 1)])),
        None
    );
    assert_eq!(string_refinement(&counts(&[])), None);
}

#[test]
fn twin_reconcile_specificity_merge() {
    use wince_core::layers_twin::apply_twin_reconcile;
    let mut results = Json::parse(
        r#"{"x.dll":{
             "Foo":{"prototype":"HANDLE Foo(LPWSTR a0, DWORD a1);","sig_source":"inferred","sig_confidence":"high","sig_evidence":[]},
             "Bar":{"prototype":"DWORD Bar(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:consts-0,127,1024"]},
             "Baz":{"prototype":"BOOL Baz(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Qux":{"prototype":"BOOL Qux(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:returns-boolish","retval:cmp-0x3"]}},
           "k.x.dll":{
             "Foo":{"prototype":"DWORD Foo(LPVOID a0, LPVOID a1);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Bar":{"prototype":"DWORD Bar(LPVOID a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Baz":{"prototype":"DWORD Baz(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Qux":{"prototype":"DWORD Qux(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]}}}"#,
    )
    .unwrap();
    let changes = apply_twin_reconcile(&mut results);
    // Foo merges specific slots from both sides onto both twins.
    for m in ["x.dll", "k.x.dll"] {
        let p = results.get(m).and_then(|mm| mm.get("Foo"))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
        assert_eq!(p, "HANDLE Foo(LPWSTR a0, LPVOID a1);");
    }
    // Bar: constant-set scalar evidence refutes the twin LPVOID.
    for m in ["x.dll", "k.x.dll"] {
        let p = results.get(m).and_then(|mm| mm.get("Bar"))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
        assert_eq!(p, "DWORD Bar(DWORD a0);");
    }
    // Baz: bare BOOL vs DWORD is not spread.
    let p = results.get("k.x.dll").and_then(|mm| mm.get("Baz"))
        .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
    assert_eq!(p, "DWORD Baz(DWORD a0);");
    // Qux: two-witness BOOL spreads to the twin.
    let p = results.get("k.x.dll").and_then(|mm| mm.get("Qux"))
        .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
    assert_eq!(p, "BOOL Qux(void);");
    assert_eq!(changes.len(), 4);
}

#[test]
fn confidence_recalibration_separates_usable() {
    use wince_core::infer_run::recalibrate_confidence;
    use wince_core::model::Entry;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Strong":{"prototype":"DWORD Strong(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["callsites:9-agree"]},
          "Weak":{"prototype":"DWORD Weak(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:stub"]},
          "Unknown":{"prototype":"void * Unknown(DWORD a0);","sig_source":"unknown","sig_confidence":"medium","sig_evidence":[]},
          "Variadic":{"prototype":"DWORD Variadic(void *, ...);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "Data":{"prototype":"DWORD Data;","sig_source":"unknown","sig_confidence":"low","sig_evidence":[],"export_kind":"data"}}}"#,
    )
    .unwrap();
    let changes = recalibrate_confidence(&mut results, Some((6, 0)));
    let get = |k: &str, f: &str| {
        results.get("x.dll").and_then(|m| m.get(k)).and_then(|e| e.get(f)).cloned()
    };
    assert_eq!(get("Strong", "sig_confidence"), Some(Json::str("high")));
    assert_eq!(get("Weak", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Unknown", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Variadic", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Data", "sig_confidence"), Some(Json::str("low")));
    // Usable contract is the old gate value for every entry,
    // including display-low ones; gate tier is preserved.
    for k in ["Strong", "Weak", "Unknown", "Variadic"] {
        assert_eq!(get(k, "sig_usable"), Some(Json::Bool(true)), "{k}");
        assert_eq!(get(k, "sig_confidence_gate"), Some(Json::str("medium")), "{k}");
        let e = Entry::from_json(results.get("x.dll").and_then(|m| m.get(k)).unwrap());
        assert!(e.usable(), "{k}");
        assert_eq!(e.tier_rank(), 2, "{k}");
    }
    assert_eq!(get("Data", "sig_usable"), Some(Json::Bool(false)));
    assert_eq!(changes.len(), 4);
}

#[test]
fn bool_arg_flow_and_forward_witness() {
    use wince_core::infer::{apply_bool_arg_flow, apply_bool_forward_witness};
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Prod":{"prototype":"BOOL Prod(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "Use":{"prototype":"DWORD Use(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-3-2"]},
          "EnumUse":{"prototype":"DWORD EnumUse(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-3-2","arg0:arith","arg0:arith-mask"]},
          "Wrap":{"prototype":"DWORD Wrap(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-1-1"]},
          "Impl":{"prototype":"DWORD Impl(BOOL a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:test0"]}}}"#,
    )
    .unwrap();
    let analyses = vec![Json::parse(
        r#"{"module":"x.dll",
            "exports":[{"key":"Prod","ordinal":1,"rva":4096},{"key":"Use","ordinal":2,"rva":8192},{"key":"EnumUse","ordinal":3,"rva":12288},{"key":"Wrap","ordinal":4,"rva":16384},{"key":"Impl","ordinal":5,"rva":20480}],
            "owncode":{"Wrap":{"passthrough_forwarded":[0],"passthrough_target_rva":20480}},
            "callsites":[
              {"target_dll":"x.dll","target_key":"Prod","retval_flow":[["x.dll","Use",0],["x.dll","EnumUse",0]]},
              {"target_dll":"x.dll","target_key":"Prod","retval_flow":[["x.dll","Use",0],["x.dll","EnumUse",0]]}]}"#,
    )
    .unwrap()];
    let flow = apply_bool_arg_flow(&mut results, &analyses);
    assert_eq!(flow.len(), 1);
    let fwd = apply_bool_forward_witness(&mut results, &analyses);
    assert_eq!(fwd.len(), 1);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("Use"), "DWORD Use(BOOL a0);");
    assert_eq!(proto("EnumUse"), "DWORD EnumUse(DWORD a0);");
    assert_eq!(proto("Wrap"), "DWORD Wrap(BOOL a0);");
}

#[test]
fn return_flow_typing_from_typed_consumers() {
    use wince_core::infer::apply_return_flow_typing;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Make":{"prototype":"DWORD Make(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["retval:checked-null","retval:stored"]},
          "Status":{"prototype":"DWORD Status(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["retval:checked-null","retval:stored","retval:cmp-0x2,1x3"]},
          "UseH":{"prototype":"DWORD UseH(HANDLE a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "UseH2":{"prototype":"DWORD UseH2(HANDLE a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]}}}"#,
    )
    .unwrap();
    let analyses = vec![Json::parse(
        r#"{"module":"x.dll",
            "exports":[{"key":"Make","ordinal":1},{"key":"Status","ordinal":2},{"key":"UseH","ordinal":3},{"key":"UseH2","ordinal":4}],
            "callsites":[
              {"target_dll":"x.dll","target_key":"Make","retval_flow":[["x.dll","UseH",0],["x.dll","UseH2",0]]},
              {"target_dll":"x.dll","target_key":"Status","retval_flow":[["x.dll","UseH",0],["x.dll","UseH2",0]]}]}"#,
    )
    .unwrap()];
    let changes = apply_return_flow_typing(&mut results, &analyses);
    assert_eq!(changes.len(), 1);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("Make"), "HANDLE Make(void);");
    // Small-constant comparison vetoes the handle reading.
    assert_eq!(proto("Status"), "DWORD Status(void);");
}

#[test]
fn stream_family_contract_gate() {
    use wince_core::infer::apply_stream_family_contract_gate;
    use wince_core::infer_run::recalibrate_confidence;
    // Family of 5 verbs; IOControl filed 5 (contract 7), Open
    // filed 1 with direct caller agreement (held), Init filed 1
    // (contract 2 at CE 6.0), Close conforming but display-low
    // evidence.  A lone verb-shaped export in another module is
    // not a family and is untouched.
    let mut results = Json::parse(
        r#"{"drv.dll":{
          "XXX_Init":{"prototype":"DWORD XXX_Init(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:prologue-1args"]},
          "XXX_Open":{"prototype":"DWORD XXX_Open(LPVOID a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["callsites:3-agree"]},
          "XXX_Close":{"prototype":"DWORD XXX_Close(LPVOID a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["v5:source:stream-contract","ce:stream-driver-Close"]},
          "XXX_Read":{"prototype":"DWORD XXX_Read(DWORD a0, DWORD a1, DWORD a2);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["v5:source:stream-contract","ce:stream-driver-Read"]},
          "XXX_IOControl":{"prototype":"DWORD XXX_IOControl(LPVOID a0, DWORD a1, LPVOID a2, DWORD a3, DWORD a4);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:prologue-5args"]}},
         "lone.dll":{
          "IOControl":{"prototype":"DWORD IOControl(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:prologue-1args"]}}}"#,
    )
    .unwrap();
    let (changes, held) =
        apply_stream_family_contract_gate(&mut results, Some((6, 0)));
    assert_eq!(changes.len(), 2);
    assert_eq!(held.len(), 1);
    let proto = |m: &str, k: &str| {
        results.get(m).and_then(|mm| mm.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(
        proto("drv.dll", "XXX_IOControl"),
        "DWORD XXX_IOControl(LPVOID a0, DWORD a1, LPVOID a2, DWORD a3, DWORD a4, DWORD a5, LPVOID a6);"
    );
    assert_eq!(
        proto("drv.dll", "XXX_Init"),
        "DWORD XXX_Init(DWORD a0, LPCVOID lpvBusContext);"
    );
    // Held by callsite agreement; lone export untouched.
    assert_eq!(proto("drv.dll", "XXX_Open"), "DWORD XXX_Open(LPVOID a0);");
    assert_eq!(proto("lone.dll", "IOControl"), "DWORD IOControl(DWORD a0);");
    // Recalibration floor: conforming family rows display medium
    // even without owncode/callsite evidence; held Open keeps its
    // callsite medium; usable stays the gate value everywhere.
    recalibrate_confidence(&mut results, Some((6, 0)));
    let conf = |m: &str, k: &str| {
        results.get(m).and_then(|mm| mm.get(k))
            .and_then(|e| e.get("sig_confidence")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(conf("drv.dll", "XXX_Close"), "medium");
    assert_eq!(conf("drv.dll", "XXX_Read"), "medium");
    assert_eq!(conf("lone.dll", "IOControl"), "medium");
}

#[test]
fn return_semantics_two_witness() {
    use wince_core::infer::apply_return_semantics;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "BoolOk":{"prototype":"DWORD BoolOk(DWORD a0);","sig_evidence":["owncode:returns-boolish","retval:zero-test-2"]},
          "BoolNoConsumer":{"prototype":"DWORD BoolNoConsumer(DWORD a0);","sig_evidence":["owncode:returns-boolish"]},
          "BoolCmpNonzero":{"prototype":"DWORD BoolCmpNonzero(DWORD a0);","sig_evidence":["owncode:returns-boolish","retval:zero-test-1","retval:cmp-0x1,2x1"]},
          "HandleOk":{"prototype":"DWORD HandleOk(DWORD a0);","sig_evidence":["retval:destroyed-3","retval:destroyer-kinds-1-top-3","retval:stored","retval:zero-test-2"]},
          "HandleScalar":{"prototype":"DWORD HandleScalar(DWORD a0);","sig_evidence":["retval:destroyed-3","retval:destroyer-kinds-1-top-3","retval:stored","retval:zero-test-2","retval:consumer-arith-4"]},
          "PtrOk":{"prototype":"DWORD PtrOk(DWORD a0);","sig_evidence":["retval:consumer-deref-4","retval:flow-arg-5"]},
          "PtrDestroyed":{"prototype":"DWORD PtrDestroyed(DWORD a0);","sig_evidence":["retval:consumer-deref-4","retval:flow-arg-5","retval:destroyed-2"]}}}"#,
    )
    .unwrap();
    let changes = apply_return_semantics(&mut results);
    assert_eq!(changes.len(), 3);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("BoolOk"), "BOOL BoolOk(DWORD a0);");
    assert_eq!(proto("BoolNoConsumer"), "DWORD BoolNoConsumer(DWORD a0);");
    assert_eq!(proto("BoolCmpNonzero"), "DWORD BoolCmpNonzero(DWORD a0);");
    assert_eq!(proto("HandleOk"), "HANDLE HandleOk(DWORD a0);");
    assert_eq!(proto("HandleScalar"), "DWORD HandleScalar(DWORD a0);");
    assert_eq!(proto("PtrOk"), "LPVOID PtrOk(DWORD a0);");
    assert_eq!(proto("PtrDestroyed"), "DWORD PtrDestroyed(DWORD a0);");
}

#[test]
fn string_types_two_witness() {
    use wince_core::infer::apply_string_types;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "WideOk":{"prototype":"DWORD WideOk(LPVOID a0, DWORD a1);","sig_evidence":["arg0:deref-size>=4-widths-2-r","arg0:deref-offsets-2-maxgap-2"]},
          "WideWidthOnly":{"prototype":"DWORD WideWidthOnly(LPVOID a0);","sig_evidence":["arg0:deref-size>=2-widths-2-r","arg0:deref-offsets-1-maxgap-0"]},
          "StructWords":{"prototype":"DWORD StructWords(LPVOID a0);","sig_evidence":["arg0:deref-size>=16-widths-2-w","arg0:deref-offsets-8-maxgap-2"]},
          "NarrowTransfer":{"prototype":"DWORD NarrowTransfer(LPVOID a0);","sig_evidence":["arg0:deref-transfer-size>=2-widths-1-r","arg0:deref-transfer-offsets-2-maxgap-1"]},
          "StubTransfer":{"prototype":"DWORD StubTransfer(LPVOID a0);","sig_evidence":["owncode:stub","arg0:deref-transfer-size>=4-widths-2-rw","arg0:deref-transfer-offsets-2-maxgap-2"]},
          "MixedWidths":{"prototype":"DWORD MixedWidths(LPVOID a0);","sig_evidence":["arg0:deref-size>=4-widths-2-r","arg0:deref-offsets-2-maxgap-2","arg0:deref-transfer-size>=4-widths-1,2,4-r","arg0:deref-transfer-offsets-2-maxgap-2"]},
          "PairW":{"prototype":"DWORD PairW(LPWSTR a0);","sig_evidence":[]},
          "PairA":{"prototype":"DWORD PairA(LPVOID a0);","sig_evidence":[]},
          "ScalarA":{"prototype":"DWORD ScalarA(DWORD a0);","sig_evidence":["arg0:const-shape-enum"]},
          "ScalarW":{"prototype":"DWORD ScalarW(LPWSTR a0);","sig_evidence":[]}}}"#,
    )
    .unwrap();
    let changes = apply_string_types(&mut results);
    assert_eq!(changes.len(), 3);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("WideOk"), "DWORD WideOk(LPWSTR a0, DWORD a1);");
    assert_eq!(proto("WideWidthOnly"), "DWORD WideWidthOnly(LPVOID a0);");
    assert_eq!(proto("StructWords"), "DWORD StructWords(LPVOID a0);");
    assert_eq!(proto("NarrowTransfer"), "DWORD NarrowTransfer(LPSTR a0);");
    assert_eq!(proto("StubTransfer"), "DWORD StubTransfer(LPVOID a0);");
    assert_eq!(proto("MixedWidths"), "DWORD MixedWidths(LPVOID a0);");
    assert_eq!(proto("PairA"), "DWORD PairA(LPSTR a0);");
    assert_eq!(proto("ScalarA"), "DWORD ScalarA(DWORD a0);");
}

#[test]
fn pointer_types_two_witness() {
    use wince_core::infer::apply_pointer_types;
    // Gate S: scalar-out (A), in/out length (B), and the
    // shapes that must not fire (flow-dominated pointer-to-
    // pointer out, never-loaded buffer, stub transfer,
    // read-write census, width-only without caller witness).
    let mut results = Json::parse(
        r#"{"x.dll":{
          "OutOk":{"prototype":"DWORD OutOk(LPVOID a0);","sig_evidence":["arg0:deref-size>=4-widths-4-w","arg0:deref-offsets-1-maxgap-0","arg0:setup-stack-addr-3","arg0:outuse-load-w4-u-d0-3","arg0:outuse-cmp-2","arg0:outuse-flow-1"]},
          "InOutOk":{"prototype":"DWORD InOutOk(LPVOID a0, LPVOID a1);","sig_evidence":["arg1:deref-size>=4-widths-4-r","arg1:deref-offsets-1-maxgap-0","arg1:setup-stack-addr-4","arg1:outuse-preinit-4","arg1:outuse-load-w4-u-d0-2","arg1:outuse-arith-2"]},
          "PtrPtrOut":{"prototype":"DWORD PtrPtrOut(LPVOID a0);","sig_evidence":["arg0:deref-size>=4-widths-4-w","arg0:deref-offsets-1-maxgap-0","arg0:setup-stack-addr-4","arg0:outuse-load-w4-u-d0-4","arg0:outuse-flow-4"]},
          "BufferNever":{"prototype":"DWORD BufferNever(LPVOID a0);","sig_evidence":["arg0:deref-size>=2-widths-2-w","arg0:deref-offsets-1-maxgap-0","arg0:setup-stack-addr-10","arg0:outuse-load-w2-u-d0-1","arg0:outuse-cmp-1","arg0:outuse-never-loaded-9"]},
          "StubTransfer":{"prototype":"DWORD StubTransfer(LPVOID a0);","sig_evidence":["owncode:stub","arg0:deref-transfer-size>=4-widths-4-w","arg0:deref-transfer-offsets-1-maxgap-0","arg0:setup-stack-addr-3","arg0:outuse-load-w4-u-d0-3","arg0:outuse-cmp-3"]},
          "ReadWrite":{"prototype":"DWORD ReadWrite(LPVOID a0);","sig_evidence":["arg0:deref-size>=1-widths-1-rw","arg0:deref-offsets-1-maxgap-0","arg0:setup-stack-addr-3","arg0:outuse-load-w1-u-d0-3","arg0:outuse-cmp-3","arg0:outuse-preinit-3"]},
          "NoCaller":{"prototype":"DWORD NoCaller(LPVOID a0);","sig_evidence":["arg0:deref-size>=4-widths-4-w","arg0:deref-offsets-1-maxgap-0"]}}}"#,
    )
    .unwrap();
    let changes = apply_pointer_types(&mut results, Some((6, 0)));
    assert_eq!(changes.len(), 2);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("OutOk"), "DWORD OutOk(LPDWORD a0);");
    assert_eq!(proto("InOutOk"), "DWORD InOutOk(LPVOID a0, LPDWORD a1);");
    assert_eq!(proto("PtrPtrOut"), "DWORD PtrPtrOut(LPVOID a0);");
    assert_eq!(proto("BufferNever"), "DWORD BufferNever(LPVOID a0);");
    assert_eq!(proto("StubTransfer"), "DWORD StubTransfer(LPVOID a0);");
    assert_eq!(proto("ReadWrite"), "DWORD ReadWrite(LPVOID a0);");
    assert_eq!(proto("NoCaller"), "DWORD NoCaller(LPVOID a0);");
}

#[test]
fn pointer_types_contract_family() {
    use wince_core::infer::apply_pointer_types;
    // 20 stream-family modules (verb-set co-occurrence >= 4):
    // contract position types apply to filed generic
    // positions, and the aggregate single-write shape at the
    // last IOControl position refines it to LPDWORD.
    let mut modules = Vec::new();
    for i in 0..20 {
        let census = if i < 15 {
            r#","sig_evidence":["arg6:deref-size>=4-widths-4-w","arg6:deref-offsets-1-maxgap-0"]"#
        } else {
            r#","sig_evidence":[]"#
        };
        modules.push(format!(
            r#""drv{i}.dll":{{
              "AAA_Init":{{"prototype":"DWORD AAA_Init(DWORD a0, DWORD a1);","sig_evidence":[]}},
              "AAA_Open":{{"prototype":"DWORD AAA_Open(DWORD a0, DWORD a1, DWORD a2);","sig_evidence":[]}},
              "AAA_Close":{{"prototype":"DWORD AAA_Close(DWORD a0);","sig_evidence":[]}},
              "AAA_IOControl":{{"prototype":"DWORD AAA_IOControl(DWORD a0, DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5, LPVOID a6);"{census}}},
              "AAA_Read":{{"prototype":"DWORD AAA_Read(DWORD a0, DWORD a1, DWORD a2);","sig_evidence":[]}}}}"#
        ));
    }
    // One arith-vetoed Init and one lone verb-shaped export
    // outside any family: neither may be typed by contract.
    modules.push(
        r#""solo.dll":{
          "BBB_Init":{"prototype":"DWORD BBB_Init(DWORD a0, DWORD a1);","sig_evidence":[]},
          "CCC_Init":{"prototype":"DWORD CCC_Init(DWORD a0, DWORD a1);","sig_evidence":["arg0:arith"]},
          "CCC_Open":{"prototype":"DWORD CCC_Open(DWORD a0, DWORD a1, DWORD a2);","sig_evidence":[]},
          "CCC_Close":{"prototype":"DWORD CCC_Close(DWORD a0);","sig_evidence":[]},
          "CCC_Read":{"prototype":"DWORD CCC_Read(DWORD a0, DWORD a1, DWORD a2);","sig_evidence":[]}}"#
            .to_string(),
    );
    let mut results =
        Json::parse(&format!("{{{}}}", modules.join(","))).unwrap();
    let changes = apply_pointer_types(&mut results, Some((6, 0)));
    // Per family module: Init 2 + IOControl arg0/2/4 LPVOID
    // + arg6 LPDWORD = 6; 20 modules = 120.  The vetoed
    // CCC_Init keeps arg0 DWORD but takes arg1 LPCVOID.
    assert_eq!(changes.len(), 121);
    let proto = |m: &str, k: &str| {
        results.get(m).and_then(|mm| mm.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(
        proto("drv0.dll", "AAA_Init"),
        "DWORD AAA_Init(LPCTSTR a0, LPCVOID a1);"
    );
    assert_eq!(
        proto("drv19.dll", "AAA_IOControl"),
        "DWORD AAA_IOControl(LPVOID a0, DWORD a1, LPVOID a2, DWORD a3, LPVOID a4, DWORD a5, LPDWORD a6);"
    );
    assert_eq!(
        proto("drv0.dll", "AAA_Read"),
        "DWORD AAA_Read(DWORD a0, DWORD a1, DWORD a2);"
    );
    assert_eq!(
        proto("solo.dll", "BBB_Init"),
        "DWORD BBB_Init(DWORD a0, DWORD a1);"
    );
    assert_eq!(
        proto("solo.dll", "CCC_Init"),
        "DWORD CCC_Init(DWORD a0, LPCVOID a1);"
    );
}

#[test]
fn width_types_two_witness() {
    use wince_core::infer::apply_width_types;
    // Double seed: fp64 body shape + pair consumption; both
    // argument pairs fold.  Int64 seed: carry chain + pair
    // consumption + sign-extension setup fixes signedness.
    // Pair consumption alone stays unresolved; body shape
    // alone (no pair consumption) does not type; a two-value
    // return shape (low pair ratio) does not type; unknown
    // int64 signedness is tagged, not guessed.
    let mut results = Json::parse(
        r#"{"x.dll":{
          "DblAdd":{"prototype":"DWORD DblAdd(DWORD a0, DWORD a1, DWORD a2, DWORD a3);","sig_evidence":["owncode:width-fp64-exp-shift20","owncode:width-fp64-implicit-bit","retval:pair-used-34","retval:sites-84","arg0:arith","arg1:arith","arg2:arith","arg3:arith","arg0:pair-setup-adjacent-load-4","arg2:pair-setup-adjacent-load-4"]},
          "I64Add":{"prototype":"DWORD I64Add(DWORD a0, DWORD a1, DWORD a2, DWORD a3);","sig_evidence":["owncode:width-int64-carry-chain","owncode:width-int64-mul64","retval:pair-used-8","retval:sites-10","arg0:arith","arg1:arith","arg2:arith","arg3:arith","arg0:pair-setup-sign-extend-3","arg0:pair-setup-adjacent-load-2","arg2:pair-setup-adjacent-load-2"]},
          "PairOnly":{"prototype":"DWORD PairOnly(DWORD a0);","sig_evidence":["retval:pair-used-24","retval:sites-37"]},
          "ShapeOnly":{"prototype":"DWORD ShapeOnly(DWORD a0, DWORD a1);","sig_evidence":["owncode:width-fp64-exp-shift20","arg0:arith","arg1:arith"]},
          "DivMod":{"prototype":"DWORD DivMod(DWORD a0, DWORD a1);","sig_evidence":["owncode:width-int64-pair-cmp","retval:pair-used-49","retval:sites-402"]},
          "I64NoSign":{"prototype":"DWORD I64NoSign(DWORD a0, DWORD a1, DWORD a2, DWORD a3);","sig_evidence":["owncode:width-int64-carry-chain","owncode:width-int64-mul64","retval:pair-used-4","retval:sites-10"]},
          "BoolPair":{"prototype":"BOOL BoolPair(DWORD a0, DWORD a1, DWORD a2, DWORD a3);","sig_evidence":["owncode:width-fp64-exp-shift20","retval:pair-used-4","retval:sites-4"]}}}"#,
    )
    .unwrap();
    let changes = apply_width_types(&mut results, &[]);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    let ev = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("sig_evidence")).map(|v| format!("{v:?}")).unwrap_or_default()
    };
    assert_eq!(proto("DblAdd"), "DOUBLE DblAdd(DOUBLE a0, DOUBLE a2);");
    assert_eq!(proto("I64Add"), "DWORD I64Add(LONGLONG a0, DWORD a2, DWORD a3);");
    assert!(ev("I64Add").contains("retval:width-int64-unknown-sign"));
    assert_eq!(proto("PairOnly"), "DWORD PairOnly(DWORD a0);");
    assert!(ev("PairOnly").contains("retval:width-pair-unresolved"));
    assert_eq!(proto("ShapeOnly"), "DWORD ShapeOnly(DWORD a0, DWORD a1);");
    assert_eq!(proto("DivMod"), "DWORD DivMod(DWORD a0, DWORD a1);");
    assert_eq!(proto("I64NoSign"), "DWORD I64NoSign(DWORD a0, DWORD a1, DWORD a2, DWORD a3);");
    assert!(ev("I64NoSign").contains("retval:width-int64-unknown-sign"));
    assert_eq!(proto("BoolPair"), "BOOL BoolPair(DWORD a0, DWORD a1, DWORD a2, DWORD a3);");
    // DblAdd ret+2 args, I64Add ret+2 args (arg2 signedness
    // from the body sign-extension idiom is absent here, so
    // arg2 folds only via adjacent-load + body kind with
    // unknown sign -> not folded).
    assert_eq!(changes.len(), 4, "changes: {changes:?}");
}

#[test]
fn width_types_flow_propagation() {
    use wince_core::infer::apply_width_types;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Prod":{"prototype":"DWORD Prod(LPVOID a0, DWORD a1);","sig_evidence":["retval:pair-used-4","retval:sites-4"]},
          "Cons":{"prototype":"DWORD Cons(DWORD a0, DWORD a1, DWORD a2, DWORD a3);","sig_evidence":["owncode:width-fp64-exp-shift20","retval:pair-used-10","retval:sites-20","arg0:arith","arg1:arith","arg2:arith","arg3:arith","arg0:pair-setup-adjacent-load-3"]}}}"#,
    )
    .unwrap();
    let analyses = vec![Json::parse(
        r#"{"module":"app.exe","callsites":[{"target_dll":"x.dll","target_key":"Prod","retval_flow":[["x.dll","Cons",0]]}]}"#,
    )
    .unwrap()];
    let changes = apply_width_types(&mut results, &analyses);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("Prod"), "DOUBLE Prod(LPVOID a0, DWORD a1);", "changes: {changes:?}");
    assert_eq!(proto("Cons"), "DOUBLE Cons(DOUBLE a0, DWORD a2, DWORD a3);");
}
