//! Parameter naming engine: Rust port of `naming/engine.py`.
//!
//! The engine is deliberately evidence-only: it classifies each
//! parameter from the inference record's evidence tags (and a usable
//! Ghidra second opinion when present), then applies either the
//! Hungarian or own-dialect label map.  It never consults a
//! dictionary and never changes arity or the 32-bit ABI layout.

use std::collections::{BTreeSet, HashSet};

pub const CONVENTIONS: [&str; 2] = ["hungarian", "own-dialect"];
pub const DEFAULT_CONVENTION: &str = "hungarian";

const HANDLE_TYPES: &[&str] = &[
    "HANDLE", "HWND", "HDC", "HKEY", "HINSTANCE", "HMODULE", "HBITMAP",
    "HBRUSH", "HFONT", "HPEN", "HCURSOR", "HICON", "HMENU", "HGDIOBJ",
    "HGLOBAL", "HLOCAL", "HRGN", "HIMAGELIST", "HINTERNET",
    "HPROPSHEETPAGE", "SOCKET",
];
const STRING_TYPES: &[&str] = &[
    "LPCWSTR", "LPCSTR", "LPWSTR", "LPSTR", "LPCTSTR", "LPTSTR",
    "LPCOLESTR", "LPOLESTR", "STRSAFE_LPWSTR",
];
const OUT_POINTER_TYPES: &[&str] = &[
    "LPDWORD", "LPLONG", "LPBOOL", "LPINT", "LPUINT", "LPWORD", "LPSHORT",
    "LPUSHORT", "LPBYTE", "LPHANDLE", "PHKEY", "PLONG", "PULONG", "PDWORD",
    "PBOOL", "PINT",
];
const INT_TYPES: &[&str] = &[
    "int", "INT", "UINT", "DWORD", "LONG", "ULONG", "SHORT", "USHORT",
    "WORD", "BYTE", "CHAR", "UCHAR", "WCHAR", "FLOAT", "DOUBLE", "HRESULT",
    "LCID", "LRESULT", "WPARAM", "LPARAM", "MMRESULT", "LSTATUS",
    "UINT_PTR", "DWORD_PTR",
];

fn contains(list: &[&str], value: &str) -> bool {
    list.contains(&value)
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Search for the Python `_FP_DECL_RE`: `\(\s*\*\s*(\w*)\s*\)`.
/// Returns `(start, end, captured_name)` in byte offsets.
fn fp_decl_search(s: &str) -> Option<(usize, usize, String)> {
    let b = s.as_bytes();
    for start in 0..b.len() {
        if b[start] != b'(' {
            continue;
        }
        let mut i = start + 1;
        while i < b.len() && (b[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'*' {
            continue;
        }
        i += 1;
        while i < b.len() && (b[i] as char).is_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let name = s[name_start..i].to_string();
        while i < b.len() && (b[i] as char).is_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b')' {
            return Some((start, i + 1, name));
        }
    }
    None
}

fn fp_with_name(ctype: &str, name: &str) -> String {
    match fp_decl_search(ctype) {
        Some((start, end, _)) => {
            format!("{}(*{}){}", &ctype[..start], name, &ctype[end..])
        }
        None => ctype.to_string(),
    }
}

/// Python `_CALLBACK_TYPE_RE` with `re.I`:
/// `_func_|_PtFunc|PROC[A-Z]*$|_CALLBACK`.
fn callback_type_match(s: &str) -> bool {
    let lower = s.to_lowercase();
    if lower.contains("_func_")
        || lower.contains("_ptfunc")
        || lower.contains("_callback")
    {
        return true;
    }
    // `proc[a-z]*$`: some occurrence of "proc" after which only
    // letters remain.
    let bytes = lower.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        if &lower[i..i + 4] == "proc"
            && lower[i + 4..].chars().all(|c| c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

fn ghidra_scalar_map(t: &str) -> Option<&'static str> {
    Some(match t {
        "undefined1" => "BYTE",
        "undefined2" => "WORD",
        "undefined4" | "undefined8" | "undefined" => "DWORD",
        "int" => "int",
        "uint" => "UINT",
        "short" => "SHORT",
        "ushort" => "USHORT",
        "char" => "CHAR",
        "byte" => "BYTE",
        "wchar_t" => "WCHAR",
        "long" => "LONG",
        "ulong" => "ULONG",
        "float" => "FLOAT",
        "double" => "DOUBLE",
        "bool" => "BOOL",
        "DWORD" => "DWORD",
        "UINT" => "UINT",
        "BOOL" => "BOOL",
        "WORD" => "WORD",
        "BYTE" => "BYTE",
        "HANDLE" => "HANDLE",
        "HWND" => "HWND",
        "HDC" => "HDC",
        "HKEY" => "HKEY",
        "HINSTANCE" => "HINSTANCE",
        "HMODULE" => "HMODULE",
        "HBITMAP" => "HBITMAP",
        "HBRUSH" => "HBRUSH",
        "HFONT" => "HFONT",
        "HPEN" => "HPEN",
        "HCURSOR" => "HCURSOR",
        "HICON" => "HICON",
        "HMENU" => "HMENU",
        "SOCKET" => "SOCKET",
        "HRESULT" => "HRESULT",
        "LCID" => "LCID",
        "LRESULT" => "LRESULT",
        "size_t" => "DWORD",
        "errno_t" => "int",
        "MMRESULT" => "MMRESULT",
        "LSTATUS" => "LSTATUS",
        "LPCWSTR" => "LPCWSTR",
        "LPCSTR" => "LPCSTR",
        "LPWSTR" => "LPWSTR",
        "LPSTR" => "LPSTR",
        "LPCTSTR" => "LPCTSTR",
        "LPTSTR" => "LPTSTR",
        "LPCOLESTR" => "LPCOLESTR",
        "LPVOID" => "LPVOID",
        "LPDWORD" => "LPDWORD",
        "PVOID" => "LPVOID",
        "LPCVOID" => "LPCVOID",
        "LPBYTE" => "LPBYTE",
        "LPWORD" => "LPWORD",
        "LPBOOL" => "LPBOOL",
        "LPLONG" => "LPLONG",
        "LPINT" => "LPINT",
        "LPUINT" => "LPUINT",
        "LPARAM" => "LPARAM",
        "WPARAM" => "WPARAM",
        "void" => "void",
        _ => return None,
    })
}

pub fn map_ghidra_type(gtype: &str) -> Option<String> {
    let t = collapse_ws(gtype.trim());
    if t.is_empty() {
        return None;
    }
    match t.as_str() {
        "char *" | "char*" => return Some("LPSTR".into()),
        "wchar_t *" | "wchar_t*" => return Some("LPWSTR".into()),
        "void *" | "void*" => return Some("LPVOID".into()),
        _ => {}
    }
    if t.ends_with('*') {
        let base = t.trim_end_matches('*').trim();
        if base == "undefined4" || base == "undefined" {
            return Some("LPDWORD".into());
        }
        let mapped = ghidra_scalar_map(base)?;
        if mapped == "void" {
            return Some("LPVOID".into());
        }
        return Some(format!("{mapped} *"));
    }
    if t == "undefined8" || t == "ulonglong" {
        return Some("DWORD".into());
    }
    ghidra_scalar_map(&t).map(|s| s.to_string())
}

fn split_params(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if ch == ',' && depth == 0 {
            parts.push(cur.trim().to_string());
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn is_name_first(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | '?' | '@' | '$')
}

fn is_name_rest(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '@' | '$')
}

/// Naming-engine prototype parser.  Returns
/// `(return_type, [(param_type, param_name)], function_name)`, or
/// `None` when the Python `_PROTO_RE` would not match.
pub fn parse_prototype(
    proto: &str,
) -> Option<(String, Vec<(String, String)>, String)> {
    let s = proto.trim();
    // The regex ends `\)\s*;?\s*$` with a greedy inner group, so the
    // parameter list closes at the last `)` (modulo a trailing `;`).
    let body = s.strip_suffix(';').map(|x| x.trim_end()).unwrap_or(s);
    if !body.ends_with(')') {
        return None;
    }
    let close = body.len() - 1;
    // Lazy return type: try `(` positions left to right.
    let bytes = body.as_bytes();
    let mut found: Option<(String, String, usize)> = None;
    for open in 0..close {
        if bytes[open] != b'(' {
            continue;
        }
        let prefix = body[..open].trim_end();
        // Trailing name token: `\*?[A-Za-z_?@$][\w?@$]*`.
        let mut start = prefix.len();
        while start > 0 {
            let c = prefix[..start].chars().next_back().unwrap();
            if is_name_rest(c) {
                start -= c.len_utf8();
            } else {
                break;
            }
        }
        if start == prefix.len() {
            continue;
        }
        let first = prefix[start..].chars().next().unwrap();
        if !is_name_first(first) {
            continue;
        }
        let mut token_start = start;
        if token_start > 0 && prefix.as_bytes()[token_start - 1] == b'*' {
            token_start -= 1;
        }
        // `\s+` between return type and the name token.
        if token_start == 0
            || !prefix[..token_start]
                .chars()
                .next_back()
                .map(|c| c.is_whitespace())
                .unwrap_or(false)
        {
            continue;
        }
        let ret_raw = prefix[..token_start].trim();
        if ret_raw.is_empty() {
            continue;
        }
        found = Some((
            collapse_ws(ret_raw),
            prefix[token_start..].to_string(),
            open,
        ));
        break;
    }
    let (mut ret, name_token, open) = found?;
    let name = if let Some(rest) = name_token.strip_prefix('*') {
        ret = format!("{ret} *").trim().to_string();
        rest.to_string()
    } else {
        name_token
    };
    if ret.ends_with('*') && !ret.ends_with(" *") {
        ret = format!("{} *", ret[..ret.len() - 1].trim_end());
    }
    let inner = body[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some((ret, Vec::new(), name));
    }
    let mut params = Vec::new();
    for p in split_params(inner) {
        let p = p.trim().to_string();
        if p == "..." {
            params.push(("...".into(), "...".into()));
            continue;
        }
        if p.contains('(') {
            let pname = fp_decl_search(&p)
                .map(|(_, _, n)| n)
                .filter(|n| !n.is_empty())
                .unwrap_or_default();
            // Python requires `(\w+)` here; an empty capture means
            // no match and an empty name, which is the same result.
            params.push((p, pname));
            continue;
        }
        params.push(parse_plain_param(&p));
    }
    Some((ret, params, name))
}

/// One non-function-pointer parameter:
/// `^(.*?)\s*(?:\*\s*)?([A-Za-z_]\w*)\s*$`.
fn parse_plain_param(p: &str) -> (String, String) {
    let trimmed = p.trim_end();
    let mut start = trimmed.len();
    while start > 0 {
        let c = trimmed[..start].chars().next_back().unwrap();
        if c.is_ascii_alphanumeric() || c == '_' {
            start -= c.len_utf8();
        } else {
            break;
        }
    }
    if start == trimmed.len() {
        return (p.to_string(), String::new());
    }
    let name = &trimmed[start..];
    let first = name.chars().next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return (p.to_string(), String::new());
    }
    let prefix = &trimmed[..start];
    // Lazy group 1: shortest split whose remainder is `\s*(\*\s*)?`.
    let mut group1: Option<&str> = None;
    for end in 0..=prefix.len() {
        if !prefix.is_char_boundary(end) {
            continue;
        }
        let rest = &prefix[end..];
        let rest_trim = rest.trim_start();
        let ok = rest_trim.is_empty()
            || (rest_trim.starts_with('*')
                && rest_trim[1..].trim_start().is_empty());
        if ok {
            group1 = Some(&prefix[..end]);
            break;
        }
    }
    let group1 = match group1 {
        Some(g) if !g.trim().is_empty() => g,
        _ => return (p.to_string(), String::new()),
    };
    let mut t = collapse_ws(group1.trim());
    if p.contains('*') && !t.ends_with('*') {
        t = format!("{t} *").trim().to_string();
    }
    (t, name.to_string())
}

#[derive(Debug, Clone, Default)]
struct ArgFacts {
    read: bool,
    deref: bool,
    arith: bool,
    nullcmp: bool,
    #[allow(dead_code)]
    neg1cmp: bool,
    callarg: bool,
    callarg_ptr_type: Option<String>,
    caller_strptr: bool,
    caller_stackptr: bool,
    caller_globalptr: bool,
    caller_ptr: bool,
    caller_load: bool,
    caller_arg: bool,
    caller_unknown: bool,
    #[allow(dead_code)]
    caller_call: bool,
    caller_consts: BTreeSet<i64>,
    ghidra_type: Option<String>,
    ghidra_raw_type: Option<String>,
}

fn slot(i: usize) -> String {
    if i < 4 {
        format!("r{i}")
    } else {
        format!("stack{}", i - 4)
    }
}

fn slot_index(slot: &str) -> Option<usize> {
    if let Some(rest) = slot.strip_prefix('r') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return rest.parse().ok();
        }
        return None;
    }
    if let Some(rest) = slot.strip_prefix("stack") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return rest.parse::<usize>().ok().map(|n| 4 + n);
        }
    }
    None
}

/// Match `ir:<family>-(r\d+|stack\d+)-(.+)` at the start of `tag`.
fn slot_tag<'a>(tag: &'a str, family: &str) -> Option<(usize, &'a str)> {
    let rest = tag.strip_prefix(family)?;
    let (slot_part, kind) = rest.split_once('-')?;
    let idx = slot_index(slot_part)?;
    if kind.is_empty() {
        return None;
    }
    Some((idx, kind))
}

fn apply_func_fact(f: &mut ArgFacts, kind: &str) {
    match kind {
        "read" => f.read = true,
        "deref" => {
            f.deref = true;
            f.read = true;
        }
        "arith" => {
            f.arith = true;
            f.read = true;
        }
        "nullcmp" => f.nullcmp = true,
        "neg1cmp" => f.neg1cmp = true,
        _ => {}
    }
}

fn apply_context_fact(f: &mut ArgFacts, kind: &str) {
    if kind == "callarg" {
        f.callarg = true;
    } else if let Some(t) = kind.strip_prefix("callarg-ptr:") {
        f.callarg = true;
        f.callarg_ptr_type = Some(t.to_string());
    } else if kind.starts_with("callarg") {
        f.callarg = true;
    }
}

fn apply_caller_fact(f: &mut ArgFacts, kind: &str) {
    let base = kind.split(':').next().unwrap_or("");
    match base {
        "strptr" => f.caller_strptr = true,
        "stackptr" => f.caller_stackptr = true,
        "globalptr" => f.caller_globalptr = true,
        "ptr" => f.caller_ptr = true,
        "load" => f.caller_load = true,
        "arg" => f.caller_arg = true,
        "unknown" => f.caller_unknown = true,
        "call" => f.caller_call = true,
        "arith" => f.arith = true,
        "const" => {
            let parts: Vec<&str> = kind.split(':').collect();
            if parts.len() >= 2 {
                if let Some(v) = parse_python_int(parts[1]) {
                    f.caller_consts.insert(v);
                }
            }
        }
        _ => {}
    }
}

/// Python `int(s, 0)`.
fn parse_python_int(s: &str) -> Option<i64> {
    let t = s.trim();
    let (sign, rest) = if let Some(r) = t.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, t)
    };
    let value = if let Some(hex) = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()?
    } else if let Some(oct) = rest
        .strip_prefix("0o")
        .or_else(|| rest.strip_prefix("0O"))
    {
        i64::from_str_radix(oct, 8).ok()?
    } else if let Some(bin) = rest
        .strip_prefix("0b")
        .or_else(|| rest.strip_prefix("0B"))
    {
        i64::from_str_radix(bin, 2).ok()?
    } else {
        rest.parse::<i64>().ok()?
    };
    Some(sign * value)
}

fn ghidra_usable(evidence: &[String]) -> bool {
    !evidence.iter().any(|t| t == "ghidra:disagree")
}

fn ghidra_params(
    ghidra_prototype: Option<&str>,
    evidence: &[String],
    nargs: usize,
) -> Option<Vec<String>> {
    let gp = ghidra_prototype?;
    if gp.is_empty() || !ghidra_usable(evidence) {
        return None;
    }
    let (_ret, params, _name) = parse_prototype(gp)?;
    if params.len() != nargs {
        return None;
    }
    Some(params.into_iter().map(|(t, _)| t).collect())
}

fn collect_facts(
    evidence: &[String],
    nargs: usize,
    ghidra_params: Option<&[String]>,
) -> Vec<ArgFacts> {
    let mut facts: Vec<ArgFacts> =
        (0..nargs).map(|_| ArgFacts::default()).collect();
    let ghidra_ptr_arg = evidence.iter().any(|t| t == "ghidra:ptr-arg");
    for tag in evidence {
        let inner = tag.strip_prefix("callsite-gap:").unwrap_or(tag);
        if let Some((idx, kind)) =
            slot_tag(inner, "ir:function-dataflow-")
        {
            if idx < nargs {
                apply_func_fact(&mut facts[idx], kind);
            }
            continue;
        }
        if let Some((idx, kind)) = slot_tag(inner, "ir:context-dataflow-")
        {
            if idx < nargs {
                apply_context_fact(&mut facts[idx], kind);
            }
            continue;
        }
        if let Some((idx, kind)) = slot_tag(inner, "ir:context-caller-") {
            if idx < nargs {
                apply_caller_fact(&mut facts[idx], kind);
            }
            continue;
        }
    }
    if let Some(gparams) = ghidra_params {
        for (i, gt) in gparams.iter().enumerate() {
            if i < nargs && !gt.is_empty() {
                facts[i].ghidra_raw_type = Some(gt.clone());
                facts[i].ghidra_type = map_ghidra_type(gt);
            }
        }
    }
    if ghidra_ptr_arg && nargs == 1 {
        facts[0].caller_ptr = true;
    }
    facts
}

#[derive(Debug, Clone, Default)]
pub struct ParamNaming {
    pub index: usize,
    pub kind: String,
    pub name: String,
    pub ctype: String,
    pub evidence: Vec<String>,
    pub strength: String,
    pub guess_note: String,
}

impl ParamNaming {
    fn new(
        index: usize,
        kind: &str,
        name: &str,
        ctype: &str,
        evidence: Vec<String>,
        strength: &str,
    ) -> Self {
        ParamNaming {
            index,
            kind: kind.into(),
            name: name.into(),
            ctype: ctype.into(),
            evidence,
            strength: strength.into(),
            guess_note: String::new(),
        }
    }
    pub fn is_guess(&self) -> bool {
        self.strength == "guess"
    }
}

fn hungarian(kind: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match kind {
        "string-pointer" => ("psz", None),
        "string-pointer-wide" => ("pwsz", Some("LPCWSTR")),
        "string-pointer-narrow" => ("psz", Some("LPCSTR")),
        "string-pointer-mutable" => ("pwsz", None),
        "buffer-pointer" => ("lpBuf", Some("LPVOID")),
        "out-pointer" => ("pdwOut", Some("LPDWORD")),
        "generic-pointer" => ("pv", Some("LPVOID")),
        "handle" => ("h", Some("HANDLE")),
        "callback" => ("pfn", None),
        "count-size" => ("cb", Some("DWORD")),
        "count-size-chars" => ("cch", Some("DWORD")),
        "flags" => ("dwFlags", Some("DWORD")),
        "bool" => ("fValue", Some("BOOL")),
        "int-uint" => ("dwVal", Some("DWORD")),
        "unknown" => ("a", Some("DWORD")),
        _ => return None,
    })
}

fn own_dialect(kind: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match kind {
        "string-pointer" => ("str", None),
        "string-pointer-wide" => ("str", Some("LPCWSTR")),
        "string-pointer-narrow" => ("str", Some("LPCSTR")),
        "string-pointer-mutable" => ("out_str", None),
        "buffer-pointer" => ("buf", Some("LPVOID")),
        "out-pointer" => ("out_value", Some("LPDWORD")),
        "generic-pointer" => ("ptr", Some("LPVOID")),
        "handle" => ("handle", Some("HANDLE")),
        "callback" => ("callback", None),
        "count-size" => ("len", Some("DWORD")),
        "count-size-chars" => ("str_len", Some("DWORD")),
        "flags" => ("flags", Some("DWORD")),
        "bool" => ("bool_value", Some("BOOL")),
        "int-uint" => ("value", Some("DWORD")),
        "unknown" => ("a", Some("DWORD")),
        _ => return None,
    })
}

fn handle_stems(ctype: &str) -> Option<(&'static str, &'static str)> {
    Some(match ctype {
        "HANDLE" => ("h", "handle"),
        "HWND" => ("hWnd", "wnd"),
        "HDC" => ("hdc", "dc"),
        "HKEY" => ("hKey", "key"),
        "HINSTANCE" => ("hInst", "inst"),
        "HMODULE" => ("hModule", "module"),
        "HBITMAP" => ("hbm", "bitmap"),
        "HBRUSH" => ("hbr", "brush"),
        "HFONT" => ("hFont", "font"),
        "HPEN" => ("hPen", "pen"),
        "HCURSOR" => ("hCursor", "cursor"),
        "HICON" => ("hIcon", "icon"),
        "HMENU" => ("hMenu", "menu"),
        "HGDIOBJ" => ("hObj", "gdi_obj"),
        "HGLOBAL" => ("hMem", "mem"),
        "HLOCAL" => ("hMem", "mem"),
        "HRGN" => ("hRgn", "region"),
        "HIMAGELIST" => ("hIml", "image_list"),
        "HINTERNET" => ("hNet", "internet"),
        "HPROPSHEETPAGE" => ("hPage", "prop_page"),
        "SOCKET" => ("s", "socket"),
        _ => return None,
    })
}

fn out_stems(base: &str) -> Option<(&'static str, &'static str)> {
    Some(match base {
        "DWORD" => ("pdwOut", "out_dword"),
        "LONG" => ("plOut", "out_long"),
        "INT" => ("pnOut", "out_int"),
        "int" => ("pnOut", "out_int"),
        "UINT" => ("puOut", "out_uint"),
        "BOOL" => ("pfOut", "out_bool"),
        "BYTE" => ("pbOut", "out_byte"),
        "WORD" => ("pwOut", "out_word"),
        "SHORT" => ("psOut", "out_short"),
        "USHORT" => ("pusOut", "out_ushort"),
        "WCHAR" => ("pwchOut", "out_wchar"),
        "CHAR" => ("pchOut", "out_char"),
        "HANDLE" => ("phOut", "out_handle"),
        "HWND" => ("phWndOut", "out_wnd"),
        "HKEY" => ("phKeyOut", "out_key"),
        _ => return None,
    })
}

fn int_stem(ctype: &str) -> Option<&'static str> {
    Some(match ctype {
        "int" => "nVal",
        "INT" => "nVal",
        "UINT" => "uVal",
        "DWORD" => "dwVal",
        "LONG" => "lVal",
        "ULONG" => "ulVal",
        "SHORT" => "sVal",
        "USHORT" => "usVal",
        "WORD" => "wVal",
        "BYTE" => "bVal",
        "CHAR" => "chVal",
        "UCHAR" => "uchVal",
        "WCHAR" => "wchVal",
        "HRESULT" => "hrVal",
        "LCID" => "lcidVal",
        "FLOAT" => "fVal",
        "DOUBLE" => "dblVal",
        "LRESULT" => "lresVal",
        _ => return None,
    })
}

fn count_stem(kind: &str, convention: &str, prev_kind: Option<&str>) -> &'static str {
    if convention == "hungarian" {
        if kind == "count-size-chars" {
            return "cchStr";
        }
        if prev_kind == Some("generic-pointer") {
            return "cbPtr";
        }
        if prev_kind == Some("out-pointer") {
            return "cbOut";
        }
        return "cbBuf";
    }
    if kind == "count-size-chars" {
        return "str_len";
    }
    if prev_kind == Some("generic-pointer") {
        return "ptr_len";
    }
    if prev_kind == Some("out-pointer") {
        return "out_len";
    }
    "buf_len"
}

/// `_label(kind, convention, ctype)` -> `(stem, default_type)`.
fn label(
    kind: &str,
    convention: &str,
    ctype: Option<&str>,
) -> (String, Option<String>) {
    if kind == "string-pointer-mutable"
        && convention == "hungarian"
        && matches!(ctype, Some("LPSTR") | Some("LPCSTR"))
    {
        return ("psz".into(), ctype.map(|s| s.to_string()));
    }
    if kind == "handle" {
        if let Some(stems) = ctype.and_then(handle_stems) {
            let stem = if convention == "hungarian" {
                stems.0
            } else {
                stems.1
            };
            return (stem.into(), ctype.map(|s| s.to_string()));
        }
    }
    if kind == "out-pointer" {
        if let Some(ct) = ctype {
            if !ct.is_empty() {
                let base = ct.trim_end_matches('*').trim();
                if let Some(stems) = out_stems(base) {
                    let stem = if convention == "hungarian" {
                        stems.0
                    } else {
                        stems.1
                    };
                    return (stem.into(), Some(ct.to_string()));
                }
                let pointee = match ct {
                    "LPDWORD" => Some("DWORD"),
                    "LPLONG" => Some("LONG"),
                    "LPBOOL" => Some("BOOL"),
                    "LPINT" => Some("INT"),
                    "LPUINT" => Some("UINT"),
                    "LPWORD" => Some("WORD"),
                    "LPBYTE" => Some("BYTE"),
                    "LPHANDLE" => Some("HANDLE"),
                    "PHKEY" => Some("HKEY"),
                    _ => None,
                };
                if let Some(stems) = pointee.and_then(out_stems) {
                    let stem = if convention == "hungarian" {
                        stems.0
                    } else {
                        stems.1
                    };
                    return (stem.into(), Some(ct.to_string()));
                }
            }
        }
    }
    if kind == "int-uint" && convention == "hungarian" {
        if let Some(stem) = ctype.and_then(int_stem) {
            return (stem.into(), ctype.map(|s| s.to_string()));
        }
    }
    let (stem, default_type) = if convention == "hungarian" {
        hungarian(kind)
    } else {
        own_dialect(kind)
    }
    .unwrap_or(("a", Some("DWORD")));
    (stem.into(), default_type.map(|s| s.to_string()))
}

fn kind_from_input_type(ctype: &str) -> Option<(&'static str, &'static str)> {
    let t = ctype.trim();
    if matches!(t, "DWORD" | "LPVOID" | "void *" | "void") {
        return None;
    }
    if contains(HANDLE_TYPES, t) {
        return Some(("handle", "plausible"));
    }
    if contains(STRING_TYPES, t) {
        if matches!(t, "LPWSTR" | "LPSTR" | "LPTSTR" | "LPOLESTR") {
            return Some(("string-pointer-mutable", "plausible"));
        }
        if t == "LPCWSTR" {
            return Some(("string-pointer-wide", "plausible"));
        }
        if t == "LPCSTR" {
            return Some(("string-pointer-narrow", "plausible"));
        }
        return Some(("string-pointer", "plausible"));
    }
    if contains(OUT_POINTER_TYPES, t) {
        return Some(("out-pointer", "plausible"));
    }
    if t == "FARPROC" {
        return Some(("callback", "plausible"));
    }
    if contains(INT_TYPES, t) || t == "BOOL" {
        return Some((
            if t == "BOOL" { "bool" } else { "int-uint" },
            "plausible",
        ));
    }
    if t.contains('*') || t.starts_with("LP") || t.starts_with('P') {
        return Some(("generic-pointer", "plausible"));
    }
    None
}

/// `(kind, ctype, strength, evidence, guess_note)`.
type Classification = (String, String, String, Vec<String>, String);

fn classify(
    kind: &str,
    ctype: &str,
    strength: &str,
    evidence: Vec<String>,
    note: &str,
) -> Classification {
    (
        kind.into(),
        ctype.into(),
        strength.into(),
        evidence,
        note.into(),
    )
}

fn classify_arg(
    i: usize,
    input_type: &str,
    f: &ArgFacts,
    prev_kind: Option<&str>,
) -> Classification {
    let slot = slot(i);
    let tag = |suffix: &str| format!("ir:function-dataflow-{slot}-{suffix}");
    let gtype = f.ghidra_type.as_deref();
    let graw = f.ghidra_raw_type.as_deref().unwrap_or("");
    if !graw.is_empty() && callback_type_match(graw) {
        return classify(
            "callback",
            gtype.unwrap_or("FARPROC"),
            "strong",
            vec![format!("ghidra:{graw}")],
            "",
        );
    }
    if input_type == "FARPROC" {
        return classify(
            "callback",
            "FARPROC",
            "plausible",
            vec!["input-type:FARPROC".into()],
            "",
        );
    }
    if !graw.is_empty() && fp_decl_search(graw).is_some() {
        return classify(
            "function-pointer",
            graw,
            "strong",
            vec![format!("ghidra:{graw}")],
            "",
        );
    }
    if f.caller_strptr {
        if gtype == Some("LPCWSTR") {
            return classify(
                "string-pointer-wide",
                "LPCWSTR",
                "strong",
                vec![
                    format!("ir:context-caller-{slot}-strptr"),
                    format!("ghidra:{graw}"),
                ],
                "",
            );
        }
        if gtype == Some("LPCSTR") {
            return classify(
                "string-pointer-narrow",
                "LPCSTR",
                "strong",
                vec![
                    format!("ir:context-caller-{slot}-strptr"),
                    format!("ghidra:{graw}"),
                ],
                "",
            );
        }
        return classify(
            "string-pointer",
            "LPCTSTR",
            "strong",
            vec![format!("ir:context-caller-{slot}-strptr")],
            "wide-vs-narrow unknown from strptr alone; LPCTSTR used",
        );
    }
    if let Some(gt) = gtype {
        if matches!(
            gt,
            "LPCWSTR"
                | "LPCSTR"
                | "LPWSTR"
                | "LPSTR"
                | "LPCTSTR"
                | "LPTSTR"
                | "LPCOLESTR"
                | "STRSAFE_LPWSTR"
        ) {
            let kind = if gt == "LPCWSTR" {
                "string-pointer-wide"
            } else if gt == "LPCSTR" {
                "string-pointer-narrow"
            } else if matches!(gt, "LPWSTR" | "LPSTR" | "LPTSTR") {
                "string-pointer-mutable"
            } else {
                "string-pointer"
            };
            return classify(
                kind,
                gt,
                "strong",
                vec![format!("ghidra:{graw}")],
                "",
            );
        }
    }
    if let Some(t) = f.callarg_ptr_type.as_deref() {
        if contains(STRING_TYPES, t) {
            let kind = if t == "LPCWSTR" {
                "string-pointer-wide"
            } else if t == "LPCSTR" {
                "string-pointer-narrow"
            } else if matches!(t, "LPWSTR" | "LPSTR") {
                "string-pointer-mutable"
            } else {
                "string-pointer"
            };
            return classify(
                kind,
                t,
                "strong",
                vec![format!("ir:context-dataflow-{slot}-callarg-ptr:{t}")],
                "",
            );
        }
        if contains(OUT_POINTER_TYPES, t) {
            return classify(
                "out-pointer",
                t,
                "strong",
                vec![format!("ir:context-dataflow-{slot}-callarg-ptr:{t}")],
                "",
            );
        }
        if t == "LPVOID" || t.contains('*') || t.starts_with("LP") || t.starts_with('P') {
            return classify(
                "generic-pointer",
                t,
                "strong",
                vec![format!("ir:context-dataflow-{slot}-callarg-ptr:{t}")],
                "",
            );
        }
        if contains(HANDLE_TYPES, t) {
            return classify(
                "handle",
                t,
                "strong",
                vec![format!("ir:context-dataflow-{slot}-callarg-ptr:{t}")],
                "",
            );
        }
    }
    if let Some(gt) = gtype {
        if contains(HANDLE_TYPES, gt) {
            return classify(
                "handle",
                gt,
                "strong",
                vec![format!("ghidra:{graw}")],
                "",
            );
        }
    }
    if contains(HANDLE_TYPES, input_type) {
        return classify(
            "handle",
            input_type,
            "plausible",
            vec![format!("input-type:{input_type}")],
            "",
        );
    }
    if let Some(gt) = gtype {
        if contains(OUT_POINTER_TYPES, gt) {
            return classify(
                "out-pointer",
                gt,
                "strong",
                vec![format!("ghidra:{graw}")],
                "",
            );
        }
    }
    if contains(OUT_POINTER_TYPES, input_type) {
        return classify(
            "out-pointer",
            input_type,
            "plausible",
            vec![format!("input-type:{input_type}")],
            "",
        );
    }
    if let Some(gt) = gtype {
        if gt.ends_with(" *")
            && matches!(
                gt[..gt.len() - 2].trim(),
                "DWORD" | "LONG" | "BOOL" | "int" | "UINT"
            )
        {
            return classify(
                "out-pointer",
                gt,
                "strong",
                vec![format!("ghidra:{graw}")],
                "pointer-to-scalar may be in/out; direction unknown",
            );
        }
    }
    if f.deref {
        let mut ev = vec![tag("deref")];
        if f.nullcmp {
            ev.push(tag("nullcmp"));
        }
        let note = "buffer direction (in/out) unknown: no write evidence";
        if let Some(gt) = gtype {
            if gt.contains('*') || gt == "LPVOID" {
                return classify("buffer-pointer", gt, "strong", ev, note);
            }
        }
        if input_type != "DWORD" {
            return classify("buffer-pointer", input_type, "strong", ev, note);
        }
        return classify("buffer-pointer", "LPVOID", "strong", ev, note);
    }
    if f.nullcmp && f.callarg {
        return classify(
            "handle",
            "HANDLE",
            "plausible",
            vec![
                tag("nullcmp"),
                format!("ir:context-dataflow-{slot}-callarg"),
            ],
            "handle vs plain pointer indistinguishable here; HANDLE is a guess",
        );
    }
    if f.nullcmp && f.caller_ptr {
        return classify(
            "generic-pointer",
            "LPVOID",
            "plausible",
            vec![
                tag("nullcmp"),
                format!("ir:context-caller-{slot}-ptr"),
            ],
            "",
        );
    }
    if f.caller_stackptr || f.caller_globalptr || f.caller_ptr {
        let src = if f.caller_stackptr {
            "stackptr"
        } else if f.caller_globalptr {
            "globalptr"
        } else {
            "ptr"
        };
        if input_type != "DWORD" {
            return classify(
                "generic-pointer",
                input_type,
                "plausible",
                vec![format!("ir:context-caller-{slot}-{src}")],
                "",
            );
        }
        if let Some(gt) = gtype {
            if gt.contains('*') || gt == "LPVOID" {
                return classify(
                    "generic-pointer",
                    gt,
                    "plausible",
                    vec![
                        format!("ir:context-caller-{slot}-{src}"),
                        format!("ghidra:{graw}"),
                    ],
                    "",
                );
            }
        }
        return classify(
            "generic-pointer",
            "LPVOID",
            "plausible",
            vec![format!("ir:context-caller-{slot}-{src}")],
            "",
        );
    }
    if f.nullcmp {
        return classify(
            "generic-pointer",
            "LPVOID",
            "plausible",
            vec![tag("nullcmp")],
            "null-checked only; could be a handle",
        );
    }
    if input_type.contains('*') || input_type == "LPVOID" {
        return classify(
            "generic-pointer",
            input_type,
            "plausible",
            vec![format!("input-type:{input_type}")],
            "",
        );
    }
    if let Some(gt) = gtype {
        if gt.contains('*') || gt == "LPVOID" {
            return classify(
                "generic-pointer",
                gt,
                "plausible",
                vec![format!("ghidra:{graw}")],
                "",
            );
        }
    }
    if matches!(
        prev_kind,
        Some(
            "string-pointer"
                | "string-pointer-wide"
                | "string-pointer-narrow"
                | "string-pointer-mutable"
                | "buffer-pointer"
                | "generic-pointer"
        )
    ) && f.arith
    {
        let mut ev = vec![tag("arith")];
        if f.read {
            ev.push(tag("read"));
        }
        if prev_kind.map(|k| k.starts_with("string-pointer")).unwrap_or(false) {
            return classify(
                "count-size-chars",
                "DWORD",
                "guess",
                ev,
                "count after a string arg; unit (chars vs bytes) is a GUESS",
            );
        }
        return classify(
            "count-size",
            "DWORD",
            "guess",
            ev,
            "count after a buffer arg; unit (bytes vs elements) is a GUESS",
        );
    }
    if gtype == Some("DWORD") && graw == "size_t" {
        return classify(
            "count-size",
            "DWORD",
            "strong",
            vec!["ghidra:size_t".into()],
            "",
        );
    }
    if !f.caller_consts.is_empty()
        && f.caller_consts.iter().all(|c| *c == 0 || *c == 1)
    {
        if f.arith {
            let mut ev = vec![tag("arith")];
            ev.extend(
                f.caller_consts
                    .iter()
                    .map(|c| format!("ir:context-caller-{slot}-const:{c}")),
            );
            return classify(
                "flags",
                "DWORD",
                "guess",
                ev,
                "flags vs bool vs small enum indistinguishable; flags is a GUESS",
            );
        }
        return classify(
            "bool",
            "BOOL",
            "guess",
            f.caller_consts
                .iter()
                .map(|c| format!("ir:context-caller-{slot}-const:{c}"))
                .collect(),
            "bool vs flags vs small enum indistinguishable; bool is a GUESS",
        );
    }
    if !f.caller_consts.is_empty()
        && f.caller_consts.iter().max().map(|m| *m <= 255).unwrap_or(false)
        && f.arith
    {
        let mut ev = vec![tag("arith")];
        ev.extend(
            f.caller_consts
                .iter()
                .map(|c| format!("ir:context-caller-{slot}-const:{c}")),
        );
        return classify(
            "flags",
            "DWORD",
            "guess",
            ev,
            "small constants + arithmetic; flags is a GUESS",
        );
    }
    if !f.caller_consts.is_empty()
        && f.caller_consts
            .iter()
            .max()
            .map(|m| *m <= 65535)
            .unwrap_or(false)
    {
        return classify(
            "int-uint",
            "DWORD",
            "plausible",
            f.caller_consts
                .iter()
                .map(|c| format!("ir:context-caller-{slot}-const:{c}"))
                .collect(),
            "small constant at call sites; could be an enum/flags value",
        );
    }
    if f.arith {
        let ev = vec![tag("arith")];
        if let Some(gt) = gtype {
            if contains(INT_TYPES, gt) {
                let mut ev = ev;
                ev.push(format!("ghidra:{graw}"));
                return classify("int-uint", gt, "strong", ev, "");
            }
        }
        if contains(INT_TYPES, input_type) {
            let mut ev = ev;
            ev.push(format!("input-type:{input_type}"));
            return classify("int-uint", input_type, "plausible", ev, "");
        }
        return classify("int-uint", "DWORD", "plausible", ev, "");
    }
    if f.read || f.caller_load || f.caller_arg || f.caller_unknown {
        let note = "read-only evidence cannot exclude a pointer";
        if let Some(gt) = gtype {
            if contains(INT_TYPES, gt) {
                return classify(
                    "int-uint",
                    gt,
                    "plausible",
                    vec![format!("ghidra:{graw}")],
                    note,
                );
            }
        }
        if contains(INT_TYPES, input_type) {
            return classify(
                "int-uint",
                input_type,
                "plausible",
                vec![format!("input-type:{input_type}")],
                note,
            );
        }
        let ev = if f.read {
            vec![tag("read")]
        } else if f.caller_load {
            vec![format!("ir:context-caller-{slot}-load")]
        } else if f.caller_arg {
            vec![format!("ir:context-caller-{slot}-arg")]
        } else {
            vec![format!("ir:context-caller-{slot}-unknown")]
        };
        return classify("int-uint", "DWORD", "plausible", ev, note);
    }
    if input_type == "LPVOID" {
        return classify(
            "generic-pointer",
            "LPVOID",
            "plausible",
            vec!["input-type:LPVOID".into()],
            "",
        );
    }
    if gtype == Some("LPVOID") {
        return classify(
            "generic-pointer",
            "LPVOID",
            "plausible",
            vec![format!("ghidra:{graw}")],
            "",
        );
    }
    if let Some((kind, strength)) = kind_from_input_type(input_type) {
        return classify(
            kind,
            input_type,
            strength,
            vec![format!("input-type:{input_type}")],
            "",
        );
    }
    if let Some(gt) = gtype {
        if let Some((kind, strength)) = kind_from_input_type(gt) {
            return classify(
                kind,
                gt,
                strength,
                vec![format!("ghidra:{graw}")],
                "",
            );
        }
    }
    classify("unknown", "DWORD", "none", Vec::new(), "")
}

const PLACEHOLDER_RETURNS: [&str; 2] = ["DWORD", "void *"];
const RETUSE_RETVAL_TAGS: &[&str] = &[
    "retval:checked-null",
    "retval:used-ptr",
    "retval:stored",
    "retval:returned",
    "nand:retval:checked-null",
    "nand:retval:used-ptr",
    "nand:retval:stored",
    "nand:retval:returned",
];
const RETUSE_IR_PREFIXES: [&str; 2] =
    ["ir:context-retuse-", "ir:v5-nand-retuse-"];
const DEMANGLE_RETURN_TAGS: [&str; 3] = [
    "round25:msvc-demangle-member",
    "round25:msvc-demangle-adjudicate",
    "round10:msvc-demangle",
];

fn positive_return_use(evidence: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for t in evidence {
        let inner = t.strip_prefix("callsite-gap:").unwrap_or(t);
        if RETUSE_RETVAL_TAGS.contains(&inner) {
            found.push(t.clone());
            continue;
        }
        for prefix in RETUSE_IR_PREFIXES {
            if let Some(rest) = inner.strip_prefix(prefix) {
                let kind = rest.split(':').next().unwrap_or("");
                if !kind.is_empty() && kind != "ignored" {
                    found.push(t.clone());
                }
                break;
            }
        }
    }
    found
}

/// `(return_type, return_kind, evidence, strength, note)`.
fn classify_return(
    evidence: &[String],
    input_ret: &str,
    ghidra_ret: Option<&str>,
) -> (String, String, Vec<String>, String, String) {
    let mut written: Option<String> = None;
    for t in evidence {
        if let Some(rest) = t.strip_prefix("ir:function-retval-written:") {
            written = Some(rest.to_string());
        }
    }
    let ret_use = positive_return_use(evidence);
    let ret_used = !ret_use.is_empty();
    // A typed input return (HANDLE/BOOL/FARPROC/LPVOID/string)
    // is an inference-stage determination with its own gates;
    // the plausible pointer guess below (checked-null+stored)
    // must not erase it.  Only placeholder returns are
    // reclassified here.
    if !PLACEHOLDER_RETURNS.contains(&input_ret) && input_ret != "void" {
        let kind = if contains(HANDLE_TYPES, input_ret) {
            "handle"
        } else if input_ret == "BOOL" {
            "bool"
        } else if input_ret == "FARPROC" {
            "function-pointer"
        } else {
            "pointer"
        };
        return (
            input_ret.into(),
            kind.into(),
            vec![format!("input-type:{input_ret}")],
            "plausible".into(),
            String::new(),
        );
    }
    let has = |tag: &str| evidence.iter().any(|t| t == tag);
    // A stub/thunk/trap body writes no return register because
    // the real return is produced elsewhere; its no-retval tag
    // is not evidence that the contract is void.  The same
    // holds for stream-contract and tools-disqualified bodies.
    let body_is_placeholder = evidence.iter().any(|t| {
        t.contains("stub")
            || t.contains("thunk")
            || t.contains("sealed")
            || t.contains("tools-disqualified")
            || t.contains("stream-contract")
            || t.starts_with("forwarder:")
            || t.contains("wrapper-forward")
    });
    if written.is_none() && !ret_used {
        if has("ir:function-retval-not-written") {
            return (
                "void".into(),
                "void".into(),
                vec!["ir:function-retval-not-written".into()],
                "strong".into(),
                String::new(),
            );
        }
        if has("owncode:no-retval") {
            let demangle = evidence
                .iter()
                .any(|t| DEMANGLE_RETURN_TAGS.contains(&t.as_str()));
            if demangle && !PLACEHOLDER_RETURNS.contains(&input_ret) {
                return (
                    input_ret.into(),
                    "unknown".into(),
                    vec!["msvc-demangle:return-overrules-no-retval".into()],
                    "plausible".into(),
                    "mangled name declares this return; a body that writes no r0 does not refute it".into(),
                );
            }
            if body_is_placeholder {
                return (
                    input_ret.into(),
                    "unknown".into(),
                    vec!["owncode:no-retval".into()],
                    "none".into(),
                    "placeholder body writes no return register; the contract return is produced elsewhere, so void is not proven".into(),
                );
            }
            return (
                input_ret.into(),
                "unknown".into(),
                vec!["owncode:no-retval".into()],
                "none".into(),
                "body writes no return register, but 64-bit and status returns share that shape; void is not proven".into(),
            );
        }
    }
    let checked_null =
        has("retval:checked-null") || has("nand:retval:checked-null");
    let used_ptr = has("retval:used-ptr") || has("nand:retval:used-ptr");
    let stored_or_returned = has("retval:stored")
        || has("retval:returned")
        || has("nand:retval:stored")
        || has("nand:retval:returned");
    // Checked-null plus stored/returned also matches a BOOL
    // FALSE check whose value is kept, so a pointer return
    // needs a second witness: the return is dereferenced,
    // destroyed by a consumer, called, or already flow-typed.
    let destroyed_count: i64 = evidence
        .iter()
        .filter_map(|t| t.strip_prefix("retval:destroyed-"))
        .filter_map(|n| n.parse::<i64>().ok())
        .max()
        .unwrap_or(0);
    let pointer_witness = used_ptr
        || destroyed_count >= 2
        || evidence
            .iter()
            .any(|t| t.starts_with("retval:called-") || t.starts_with("retval:flow-type-"));
    if let Some(written) = written.as_deref() {
        let kinds: Vec<&str> = written.split(',').collect();
        if kinds.iter().all(|k| *k == "const:0" || *k == "const:1") {
            return (
                "BOOL".into(),
                "bool".into(),
                vec![format!("ir:function-retval-written:{written}")],
                "plausible".into(),
                "only 0/1 ever written; BOOL vs small status is a GUESS".into(),
            );
        }
        if checked_null && stored_or_returned {
            let ev = vec![
                format!("ir:function-retval-written:{written}"),
                "retval:checked-null".into(),
            ];
            if let Some(gr) = ghidra_ret {
                if contains(HANDLE_TYPES, gr) || gr.ends_with('*') {
                    return (
                        gr.into(),
                        "handle-or-pointer".into(),
                        ev,
                        "strong".into(),
                        String::new(),
                    );
                }
            }
            if pointer_witness {
                return (
                    "LPVOID".into(),
                    "pointer".into(),
                    ev,
                    "plausible".into(),
                    "pointer vs handle indistinguishable from use alone".into(),
                );
            }
            return (
                input_ret.into(),
                "unknown".into(),
                ev,
                "none".into(),
                "checked-null and stored also match a BOOL FALSE check; pointer return is possible but not proven".into(),
            );
        }
        return (
            input_ret.into(),
            "int".into(),
            vec![format!("ir:function-retval-written:{written}")],
            "plausible".into(),
            String::new(),
        );
    }
    if checked_null && stored_or_returned {
        if let Some(gr) = ghidra_ret {
            if contains(HANDLE_TYPES, gr) {
                return (
                    gr.into(),
                    "handle".into(),
                    vec![
                        "retval:checked-null".into(),
                        "retval:stored-or-returned".into(),
                    ],
                    "strong".into(),
                    String::new(),
                );
            }
            if gr.ends_with('*') {
                return (
                    gr.into(),
                    "pointer".into(),
                    vec![
                        "retval:checked-null".into(),
                        "retval:stored-or-returned".into(),
                    ],
                    "strong".into(),
                    String::new(),
                );
            }
        }
        if pointer_witness {
            return (
                "LPVOID".into(),
                "pointer".into(),
                vec![
                    "retval:checked-null".into(),
                    "retval:stored-or-returned".into(),
                ],
                "plausible".into(),
                "pointer vs handle indistinguishable from use alone".into(),
            );
        }
        return (
            input_ret.into(),
            "unknown".into(),
            vec![
                "retval:checked-null".into(),
                "retval:stored-or-returned".into(),
            ],
            "none".into(),
            "checked-null is CMP r0,#0, which also matches a BOOL FALSE check; pointer return is possible but not proven".into(),
        );
    }
    if ghidra_ret == Some("void") {
        if !ret_use.is_empty() {
            return (
                input_ret.into(),
                "unknown".into(),
                ret_use,
                "plausible".into(),
                "callers consume the return value, so the function cannot be void; Ghidra void does not override live return-use evidence".into(),
            );
        }
        if !PLACEHOLDER_RETURNS.contains(&input_ret) {
            return (
                input_ret.into(),
                "unknown".into(),
                vec!["ghidra:void-overruled-by-filed-return".into()],
                "plausible".into(),
                "filed return type is not the DWORD placeholder; Ghidra void does not override a typed return".into(),
            );
        }
        if body_is_placeholder {
            return (
                input_ret.into(),
                "unknown".into(),
                vec!["ghidra:void".into()],
                "none".into(),
                "placeholder body; a void decompilation of a stub does not prove a void contract".into(),
            );
        }
        return (
            "void".into(),
            "void".into(),
            vec!["ghidra:void".into()],
            "plausible".into(),
            String::new(),
        );
    }
    (
        input_ret.into(),
        "unknown".into(),
        Vec::new(),
        "none".into(),
        String::new(),
    )
}

fn ghidra_return(
    ghidra_prototype: Option<&str>,
    evidence: &[String],
) -> Option<String> {
    let gp = ghidra_prototype?;
    if gp.is_empty() || !ghidra_usable(evidence) {
        return None;
    }
    let (ret, _params, _name) = parse_prototype(gp)?;
    if ret.ends_with('*') {
        let base = ret[..ret.len() - 1].trim();
        return map_ghidra_type(&format!("{base} *"));
    }
    map_ghidra_type(&ret)
}

fn render_param(p: &ParamNaming) -> String {
    if p.kind == "varargs" {
        return "...".into();
    }
    if p.kind == "function-pointer"
        || p.ctype.contains(&format!("(*{})", p.name))
    {
        return p.ctype.clone();
    }
    format!("{} {}", p.ctype, p.name)
}

#[derive(Debug, Clone)]
pub struct NamedPrototype {
    pub name: String,
    pub module: String,
    pub status: String,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub return_type: String,
    pub return_kind: String,
    pub return_evidence: Vec<String>,
    pub params: Vec<ParamNaming>,
    pub input_prototype: String,
    pub note: String,
}

impl Default for NamedPrototype {
    fn default() -> Self {
        NamedPrototype {
            name: String::new(),
            module: String::new(),
            status: "named".into(),
            confidence: "none".into(),
            evidence: Vec::new(),
            return_type: "DWORD".into(),
            return_kind: "unknown".into(),
            return_evidence: Vec::new(),
            params: Vec::new(),
            input_prototype: String::new(),
            note: String::new(),
        }
    }
}

impl NamedPrototype {
    pub fn prototype(&self) -> String {
        if self.status == "unparseable" {
            return self.input_prototype.clone();
        }
        let args = if self.params.is_empty() {
            "void".to_string()
        } else {
            self.params
                .iter()
                .map(render_param)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let join = if self.return_type.ends_with('*') { "" } else { " " };
        format!("{}{}{}({});", self.return_type, join, self.name, args)
    }

    pub fn declaration(&self) -> String {
        format!("extern {}", self.prototype())
    }

    pub fn format_comment(&self) -> String {
        if self.status == "pending-v3" {
            return format!(
                "/* NAMING-PENDING (v3:dict-confirmed): {} -- prototype kept as-is pending the user's decision (keep vs re-derive from device evidence alone). Not re-derived by the naming engine. */",
                self.name
            );
        }
        if self.status == "unknown" {
            return format!(
                "/* NAMING-GENERATED (none): {} -- placeholder prototype kept as-is; device evidence, if any, is listed above. Names are NOT documented names. */",
                self.name
            );
        }
        if self.status == "unparseable" {
            return format!(
                "/* NAMING-GENERATED: {} -- input prototype could not be parsed; kept as-is. */",
                self.name
            );
        }
        let mut lines = vec![format!(
            "/* NAMING-GENERATED ({}): {} -- names are evidence-derived, NOT documented names.",
            self.confidence, self.name
        )];
        for p in &self.params {
            if p.kind == "unknown" {
                lines.push(format!(
                    "   a{} kept as placeholder (no per-arg evidence; kind NOT invented).",
                    p.index
                ));
            } else {
                let guess = if p.guess_note.is_empty() {
                    String::new()
                } else {
                    format!(" -- {}", p.guess_note)
                };
                let ev = if p.evidence.is_empty() {
                    "no direct tag".to_string()
                } else {
                    p.evidence.join(", ")
                };
                lines.push(format!(
                    "   a{} -> {} [{}, {}: {}]{}",
                    p.index, p.name, p.kind, p.strength, ev, guess
                ));
            }
        }
        if !self.return_evidence.is_empty() {
            lines.push(format!(
                "   return {} [{}: {}]",
                self.return_type,
                self.return_kind,
                self.return_evidence.join(", ")
            ));
        }
        lines.push("*/".into());
        lines.join("\n")
    }
}

/// The subset of an inference record the naming engine reads.
#[derive(Debug, Clone, Default)]
pub struct NamingRecord {
    pub prototype: String,
    pub sig_confidence: String,
    pub sig_evidence: Vec<String>,
    pub sig_source: String,
    pub ghidra_prototype: Option<String>,
    pub name: String,
}

pub fn is_pending_v3(evidence: &[String]) -> bool {
    evidence.iter().any(|t| t == "v3:dict-confirmed")
}

fn unique_name(stem: &str, used: &HashSet<String>) -> String {
    if !used.contains(stem) {
        return stem.to_string();
    }
    let mut n = 2;
    loop {
        let candidate = format!("{stem}{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

pub fn name_prototype(
    record: &NamingRecord,
    convention: &str,
    module: &str,
    name: &str,
) -> Result<NamedPrototype, String> {
    if !CONVENTIONS.contains(&convention) {
        return Err(format!(
            "unknown convention {convention:?}; expected one of {CONVENTIONS:?}"
        ));
    }
    let proto = record.prototype.clone();
    let confidence = if record.sig_confidence.is_empty() {
        "none".to_string()
    } else {
        record.sig_confidence.clone()
    };
    let evidence = record.sig_evidence.clone();
    let parsed = parse_prototype(&proto);
    let (ret, params, fname) = match parsed {
        Some(v) => v,
        None => {
            let fname = if !name.is_empty() {
                name.to_string()
            } else if !record.name.is_empty() {
                record.name.clone()
            } else {
                "?".to_string()
            };
            return Ok(NamedPrototype {
                name: fname,
                module: module.into(),
                status: "unparseable".into(),
                confidence,
                evidence,
                input_prototype: proto,
                ..Default::default()
            });
        }
    };
    let fname = if !name.is_empty() {
        name.to_string()
    } else if !fname.is_empty() {
        fname
    } else if !record.name.is_empty() {
        record.name.clone()
    } else {
        "?".to_string()
    };
    if is_pending_v3(&evidence) {
        let named_params = params
            .iter()
            .enumerate()
            .map(|(i, (ptype, pname))| {
                ParamNaming::new(i, "pending-v3", pname, ptype, Vec::new(), "none")
            })
            .collect();
        return Ok(NamedPrototype {
            name: fname,
            module: module.into(),
            status: "pending-v3".into(),
            confidence,
            evidence,
            return_type: ret,
            return_kind: "pending-v3".into(),
            params: named_params,
            input_prototype: proto,
            note: "pending user decision; not re-derived".into(),
            ..Default::default()
        });
    }
    if record.sig_source == "unknown"
        || (confidence == "none" && evidence.is_empty())
    {
        let named_params = params
            .iter()
            .enumerate()
            .map(|(i, (ptype, pname))| {
                ParamNaming::new(i, "unknown", pname, ptype, Vec::new(), "none")
            })
            .collect();
        return Ok(NamedPrototype {
            name: fname,
            module: module.into(),
            status: "unknown".into(),
            confidence,
            evidence,
            return_type: ret,
            return_kind: "unknown".into(),
            params: named_params,
            input_prototype: proto,
            ..Default::default()
        });
    }
    let gparams = ghidra_params(
        record.ghidra_prototype.as_deref(),
        &evidence,
        params.len(),
    );
    let facts = collect_facts(&evidence, params.len(), gparams.as_deref());
    let mut named: Vec<ParamNaming> = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();
    let mut prev_kind: Option<String> = None;
    for (i, (ptype, _pname)) in params.iter().enumerate() {
        if ptype == "..." {
            named.push(ParamNaming::new(
                i,
                "varargs",
                "...",
                "...",
                Vec::new(),
                "none",
            ));
            prev_kind = None;
            continue;
        }
        if fp_decl_search(ptype).is_some() {
            let (stem, _) = label("callback", convention, None);
            let pname = unique_name(&stem, &used_names);
            used_names.insert(pname.clone());
            named.push(ParamNaming::new(
                i,
                "function-pointer",
                &pname,
                &fp_with_name(ptype, &pname),
                vec!["input-type:function-pointer".into()],
                "plausible",
            ));
            prev_kind = Some("function-pointer".into());
            continue;
        }
        let (kind, mut ctype, strength, ev, guess_note) =
            classify_arg(i, ptype, &facts[i], prev_kind.as_deref());
        let pname = if kind == "unknown" {
            format!("a{i}")
        } else if kind == "function-pointer" {
            let (stem, _) = label("callback", convention, None);
            let pname = unique_name(&stem, &used_names);
            ctype = fp_with_name(&ctype, &pname);
            pname
        } else if kind == "count-size" || kind == "count-size-chars" {
            let stem = count_stem(&kind, convention, prev_kind.as_deref());
            if ctype.is_empty() {
                ctype = "DWORD".into();
            }
            unique_name(stem, &used_names)
        } else {
            let (stem, default_type) =
                label(&kind, convention, Some(&ctype));
            if ctype.is_empty() {
                ctype = default_type.unwrap_or_else(|| "DWORD".into());
            }
            unique_name(&stem, &used_names)
        };
        if kind != "varargs" {
            used_names.insert(pname.clone());
        }
        let mut param =
            ParamNaming::new(i, &kind, &pname, &ctype, ev, &strength);
        param.guess_note = guess_note;
        named.push(param);
        prev_kind = Some(kind);
    }
    let gret = ghidra_return(record.ghidra_prototype.as_deref(), &evidence);
    let (mut new_ret, mut ret_kind, ret_ev, _ret_strength, _ret_note) =
        classify_return(&evidence, &ret, gret.as_deref());
    if ret == "void" {
        new_ret = "void".into();
        ret_kind = "void".into();
    }
    Ok(NamedPrototype {
        name: fname,
        module: module.into(),
        status: "named".into(),
        confidence,
        evidence,
        return_type: new_ret,
        return_kind: ret_kind,
        return_evidence: ret_ev,
        params: named,
        input_prototype: proto,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_name() {
        let (ret, params, name) =
            parse_prototype("DWORD Foo(LPCWSTR a0, DWORD a1);").unwrap();
        assert_eq!(ret, "DWORD");
        assert_eq!(name, "Foo");
        assert_eq!(params[0], ("LPCWSTR".into(), "a0".into()));
        let rec = NamingRecord {
            prototype: "DWORD Foo(LPCWSTR a0, DWORD a1)".into(),
            sig_confidence: "medium".into(),
            sig_evidence: vec![
                "ir:context-caller-r0-strptr".into(),
                "ir:function-dataflow-r1-arith".into(),
            ],
            sig_source: "inferred".into(),
            ..Default::default()
        };
        let named = name_prototype(&rec, "hungarian", "", "").unwrap();
        assert_eq!(named.params[0].name, "psz");
        assert_eq!(named.params[0].ctype, "LPCTSTR");
        assert_eq!(named.params[1].kind, "count-size-chars");
    }

    #[test]
    fn return_guess_needs_second_witness() {
        let ev: Vec<String> = vec![
            "retval:checked-null".into(),
            "retval:stored".into(),
        ];
        let (ret, ..) = classify_return(&ev, "DWORD", None);
        assert_eq!(ret, "DWORD");
        let mut ev2 = ev.clone();
        ev2.push("retval:destroyed-3".into());
        let (ret, ..) = classify_return(&ev2, "DWORD", None);
        assert_eq!(ret, "LPVOID");
        let ev3: Vec<String> = vec![
            "owncode:no-retval".into(),
            "owncode:stub".into(),
        ];
        let (ret, ..) = classify_return(&ev3, "DWORD", None);
        assert_eq!(ret, "DWORD");
    }

    #[test]
    fn plain_param_edges() {
        assert_eq!(
            parse_plain_param("DWORD *a0"),
            ("DWORD *".into(), "a0".into())
        );
        assert_eq!(
            parse_plain_param("void *"),
            ("void *".into(), String::new())
        );
        assert_eq!(
            parse_plain_param("DWORD"),
            ("DWORD".into(), String::new())
        );
    }
}
