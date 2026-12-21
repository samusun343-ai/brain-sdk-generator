//! MSVC name demangling layers: Rust port of
//! `extract/msvc_demangle.py` (global/member decode, demangle
//! rule, adjudication, wrapper-shift).

use crate::infer::{evidence_of, farr, fi, fs, obj, set_evidence, sorted_keys};
use crate::model::Json;
use std::collections::{HashMap, HashSet};

fn primitive(ch: char) -> Option<&'static str> {
    Some(match ch {
        'H' | 'I' | 'J' | 'K' | 'F' | 'G' | 'C' | 'D' | 'E' => "DWORD",
        _ => return None,
    })
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> u8 {
        self.s.get(self.i).copied().unwrap_or(0)
    }
    fn take(&mut self) -> Option<u8> {
        let ch = *self.s.get(self.i)?;
        self.i += 1;
        Some(ch)
    }
    fn expect(&mut self, ch: u8) -> Option<()> {
        if self.take()? == ch {
            Some(())
        } else {
            None
        }
    }
    fn parse_type(&mut self) -> Option<&'static str> {
        let ch = self.peek();
        if ch == b'_' {
            let tok = self.s.get(self.i..self.i + 2)?;
            let v = match tok {
                b"_N" => "BOOL",
                b"_W" => "DWORD",
                _ => return None,
            };
            self.i += 2;
            return Some(v);
        }
        if let Some(v) = primitive(ch as char) {
            self.i += 1;
            return Some(v);
        }
        match ch {
            b'M' | b'N' => None,
            b'P' => {
                self.i += 1;
                let qual = self.take()?;
                if qual == b'6' {
                    self.parse_function_pointer_body()?;
                    return Some("LPVOID");
                }
                if !matches!(qual, b'A' | b'B' | b'Q') {
                    return None;
                }
                self.parse_pointee()
            }
            b'A' => {
                self.i += 1;
                self.parse_referent()
            }
            b'U' | b'V' | b'T' => {
                self.i += 1;
                self.parse_qualified_name()?;
                Some("LPVOID")
            }
            b'W' => {
                self.i += 1;
                self.parse_qualified_name()?;
                Some("DWORD")
            }
            _ => None,
        }
    }
    fn parse_pointee(&mut self) -> Option<&'static str> {
        let ch = self.peek();
        match ch {
            b'X' => {
                self.i += 1;
                Some("LPVOID")
            }
            b'D' => {
                self.i += 1;
                Some("LPSTR")
            }
            b'_' => {
                if self.s.get(self.i..self.i + 2) == Some(b"_W".as_slice()) {
                    self.i += 2;
                    Some("LPWSTR")
                } else {
                    None
                }
            }
            b'U' | b'V' | b'T' => {
                self.i += 1;
                self.parse_qualified_name()?;
                Some("LPVOID")
            }
            b'6' => {
                self.parse_function_pointer_body()?;
                Some("LPVOID")
            }
            _ => {
                if primitive(ch as char).is_some() {
                    self.i += 1;
                    Some("LPVOID")
                } else {
                    None
                }
            }
        }
    }
    fn parse_referent(&mut self) -> Option<&'static str> {
        let ch = self.peek();
        match ch {
            b'A' | b'B' => {
                self.i += 1;
                self.parse_referent()
            }
            b'U' | b'V' | b'T' => {
                self.i += 1;
                self.parse_qualified_name()?;
                Some("LPVOID")
            }
            b'P' => self.parse_type(),
            _ => {
                let v = primitive(ch as char)?;
                self.i += 1;
                Some(v)
            }
        }
    }
    fn parse_qualified_name(&mut self) -> Option<()> {
        loop {
            if self.peek().is_ascii_digit() {
                self.i += 1;
            } else {
                // [A-Za-z_?$][A-Za-z0-9_?$]*
                let first = self.peek();
                if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b'?' | b'$')) {
                    return None;
                }
                self.i += 1;
                while {
                    let c = self.peek();
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'?' | b'$')
                } {
                    self.i += 1;
                }
                if self.peek() != b'@' {
                    return None;
                }
                self.i += 1;
            }
            if self.peek() == b'@' {
                self.i += 1;
                return Some(());
            }
            if self.i >= self.s.len() {
                return None;
            }
        }
    }
    fn parse_function_pointer_body(&mut self) -> Option<()> {
        let cc = self.take()?;
        if !matches!(cc, b'A' | b'B' | b'C' | b'D' | b'E') {
            return None;
        }
        if self.peek() == b'X' {
            self.i += 1;
        } else {
            self.parse_type()?;
        }
        self.parse_args().map(|_| ())
    }
    fn parse_args(&mut self) -> Option<Vec<&'static str>> {
        if self.peek() == b'X' && self.s.get(self.i + 1) == Some(&b'Z') {
            self.i += 2;
            return Some(Vec::new());
        }
        let mut args = Vec::new();
        loop {
            if self.peek() == b'@' {
                self.i += 1;
                self.expect(b'Z')?;
                return Some(args);
            }
            if self.peek() == b'Z' || self.i >= self.s.len() {
                return None;
            }
            args.push(self.parse_type()?);
            if self.i >= self.s.len() {
                return None;
            }
        }
    }
}

pub fn demangle_msvc_global(name: &str) -> Option<(&'static str, Vec<&'static str>)> {
    if !name.starts_with('?') || name.contains('$') {
        return None;
    }
    // re.search('@Y([A-Za-z])', name)
    let bytes = name.as_bytes();
    let mut m: Option<(usize, u8)> = None;
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'@' && bytes[i + 1] == b'Y' && bytes[i + 2].is_ascii_alphabetic() {
            m = Some((i, bytes[i + 2]));
            break;
        }
    }
    let (start, cc) = m?;
    if !matches!(cc, b'A' | b'B' | b'C' | b'D' | b'E') {
        return None;
    }
    let head = &name[1..start];
    if head.is_empty() || head.contains("@@") || head.starts_with('@') {
        return None;
    }
    let mut parser = Parser {
        s: name[start + 3..].as_bytes(),
        i: 0,
    };
    let ret = if parser.peek() == b'X' {
        parser.i += 1;
        "void"
    } else {
        parser.parse_type()?
    };
    let args = parser.parse_args()?;
    if parser.i != parser.s.len() {
        return None;
    }
    Some((ret, args))
}

/// (ret, args, is_member, is_static, ctor)
pub fn demangle_msvc(
    name: &str,
) -> Option<(Option<&'static str>, Vec<&'static str>, bool, bool, bool)> {
    if !name.starts_with('?') || name.contains('$') {
        return None;
    }
    if name.contains("@@3")
        || name.starts_with("??_7")
        || name.starts_with("??_8")
        || name.starts_with("??_R")
    {
        return None;
    }
    if let Some((ret, args)) = demangle_msvc_global(name) {
        return Some((Some(ret), args, false, false, false));
    }
    // ^\?(.*?)@@([QSUA])([A-D])([A-E])(.*)$
    let bytes = name.as_bytes();
    let mut found: Option<(u8, usize)> = None; // (kind, rest_start)
    for head_end in 1..bytes.len() {
        if bytes.get(head_end) == Some(&b'@')
            && bytes.get(head_end + 1) == Some(&b'@')
            && matches!(bytes.get(head_end + 2), Some(b'Q' | b'S' | b'U' | b'A'))
            && matches!(bytes.get(head_end + 3), Some(b'A'..=b'D'))
            && matches!(bytes.get(head_end + 4), Some(b'A'..=b'E'))
        {
            found = Some((bytes[head_end + 2], head_end + 5));
            break;
        }
    }
    let (kind, rest_start) = found?;
    let mut parser = Parser {
        s: name[rest_start..].as_bytes(),
        i: 0,
    };
    let mut ctor = false;
    let ret = if parser.peek() == b'@' {
        parser.i += 1;
        ctor = true;
        None
    } else if parser.peek() == b'X' {
        parser.i += 1;
        Some("void")
    } else {
        Some(parser.parse_type()?)
    };
    let mut args = parser.parse_args()?;
    if parser.i != parser.s.len() {
        return None;
    }
    if kind != b'S' {
        let mut with_this = vec!["LPVOID"];
        with_this.extend(args);
        args = with_this;
    }
    Some((ret, args, true, kind == b'S', ctor))
}

fn parse_filed_prototype(proto: &str) -> Option<(String, Vec<String>)> {
    if proto.is_empty() {
        return None;
    }
    // ^(.*?)\s+\S+\s*\((.*)\)\s*;\s*$  on proto.strip()
    let s = proto.trim();
    let s = s.strip_suffix(';')?.trim_end();
    if !s.ends_with(')') {
        return None;
    }
    // find '(' such that head matches (.*?)\s+\S+\s* with lazy ret:
    // ret is minimal; equivalently name is the last \S+ token and
    // ret everything before the whitespace run preceding it, but
    // lazy matching with \S+ greedy... For prototypes of the form
    // "RET NAME(args);" both readings coincide. Try '(' positions
    // left to right (inner (.*) greedy to final ')').
    let mut result = None;
    for open in s.match_indices('(').map(|(i, _)| i) {
        let head = s[..open].trim_end();
        // head = ret \s+ name(\S+)
        let name_start = match head.rfind(|c: char| c.is_whitespace()) {
            Some(i) => i + 1,
            None => continue,
        };
        let ret = head[..name_start].trim_end();
        if ret.is_empty() {
            continue;
        }
        // lazy ret: first '(' that yields a match wins only if
        // ret minimal; Python tries increasing ret length, which
        // prefers the earliest name token. Replicate by scanning
        // name token positions instead:
        result = Some((ret.to_string(), s[open + 1..s.len() - 1].to_string()));
        break;
    }
    // NOTE: lazy-ret scan: find smallest ret such that
    // ret + \s+ + \S+ + \s* + '(' matches. That is: iterate
    // whitespace boundaries in head.
    let lazy = lazy_filed_head(s);
    let (ret, inner) = lazy.or(result)?;
    let inner = inner.trim();
    if inner.is_empty() || inner == "void" {
        return Some((ret, Vec::new()));
    }
    let mut types = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part == "..." {
            return None;
        }
        // ^(.*\S)\s+a\d+$
        let ty = strip_arg_name(part)?;
        types.push(ty.trim().to_string());
    }
    Some((ret, types))
}

fn lazy_filed_head(s: &str) -> Option<(String, String)> {
    // s ends with ')'. Pattern: (.*?)\s+\S+\s*\((.*)\)\s*$
    // Try ret end positions from smallest: ret = s[..i], then
    // \s+ , \S+ name, \s*, '(', inner to last ')'.
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if !bytes[i].is_ascii_whitespace() {
            continue;
        }
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'(' {
            j += 1;
        }
        if j == name_start {
            continue;
        }
        let mut k = j;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if bytes.get(k) != Some(&b'(') {
            continue;
        }
        // inner (.*) then final ')'
        let ret = s[..i].trim().to_string();
        return Some((ret, s[k + 1..s.len() - 1].to_string()));
    }
    None
}

fn strip_arg_name(part: &str) -> Option<String> {
    // ^(.*\S)\s+a\d+$  greedy: last whitespace run before a<digits>
    let bytes = part.as_bytes();
    let mut end = bytes.len();
    let mut digits = 0;
    while end > 0 && bytes[end - 1].is_ascii_digit() {
        end -= 1;
        digits += 1;
    }
    if digits == 0 || end == 0 || bytes[end - 1] != b'a' {
        return None;
    }
    let a_pos = end - 1;
    if a_pos == 0 || !bytes[a_pos - 1].is_ascii_whitespace() {
        return None;
    }
    let ty = part[..a_pos].trim_end();
    if ty.is_empty() {
        return None;
    }
    Some(ty.to_string())
}

fn more_specific(new: &str, old: &str) -> bool {
    if new == old {
        return true;
    }
    !(new == "DWORD"
        && matches!(old, "LPVOID" | "LPSTR" | "LPWSTR" | "LPCVOID" | "LPCTSTR" | "BOOL"))
}

fn build_prototype(name: &str, ret: &str, args: &[&str]) -> String {
    let head = if ret.ends_with('*') {
        format!("{ret}{name}")
    } else {
        format!("{ret} {name}")
    };
    if args.is_empty() {
        return format!("{head}(void);");
    }
    let params: Vec<String> = args
        .iter()
        .enumerate()
        .map(|(i, t)| format!("{t} a{i}"))
        .collect();
    format!("{head}({});", params.join(", "))
}

fn is_placeholder(entry: &Json, key: &str) -> bool {
    fs(entry, "prototype").unwrap_or("").trim() == format!("void *{key}(void);")
}

fn sorted_entries(results: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for mod_ in sorted_keys(results) {
        for key in results.get(&mod_).map(sorted_keys).unwrap_or_default() {
            out.push((mod_.clone(), key));
        }
    }
    out
}

pub fn apply_demangle_adjudication(results: &mut Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for (mod_, key) in sorted_entries(results) {
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        let (ret, args, _mem, _stat, ctor) = match demangle_msvc(&key) {
            Some(d) => d,
            None => continue,
        };
        if ret.is_none() && !ctor {
            continue;
        }
        if ret.is_none() {
            if is_placeholder(&entry, &key) {
                continue;
            }
            let (fret, fargs) =
                match parse_filed_prototype(fs(&entry, "prototype").unwrap_or("")) {
                    Some(f) if args.len() == f.1.len() + 1 => f,
                    _ => continue,
                };
            let mut overlap: Vec<&str> = args
                .iter()
                .zip(fargs.iter())
                .map(|(a, f)| if more_specific(a, f) { *a } else { f.as_str() })
                .collect();
            overlap.push(args[args.len() - 1]);
            let new_proto = build_prototype(&key, &fret, &overlap);
            if Json::str(&new_proto)
                == entry.get("prototype").cloned().unwrap_or(Json::Null)
            {
                continue;
            }
            let mut new_entry = entry.clone();
            let mut evidence = evidence_of(&new_entry);
            let tag = "round25:msvc-demangle-adjudicate";
            if !evidence.iter().any(|t| t == tag) {
                evidence.push(tag.to_string());
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("msvc-demangle-adjudicate")),
                ("rule", Json::str("B3-ctor")),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
            ]));
            new_entry.set("prototype", Json::str(&new_proto));
            set_evidence(&mut new_entry, evidence);
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                *e = new_entry;
            }
            continue;
        }
        let ret = ret.unwrap();
        if is_placeholder(&entry, &key) {
            if !matches!(fs(&entry, "sig_confidence"), Some("low") | Some("none")) {
                continue;
            }
            let new_proto = build_prototype(&key, ret, &args);
            let mut new_entry = entry.clone();
            let mut evidence = evidence_of(&new_entry);
            let tag = "round25:msvc-demangle-member";
            if !evidence.iter().any(|t| t == tag) {
                evidence.push(tag.to_string());
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("msvc-demangle-member")),
                ("rule", Json::str("A")),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                ("new_tier", Json::str("medium")),
            ]));
            new_entry.set("prototype", Json::str(&new_proto));
            new_entry.set("sig_confidence", Json::str("medium"));
            if fs(&new_entry, "sig_source") == Some("unknown") {
                new_entry.set("sig_source", Json::str("inferred"));
            }
            set_evidence(&mut new_entry, evidence);
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                *e = new_entry;
            }
            continue;
        }
        let (fret, fargs) =
            match parse_filed_prototype(fs(&entry, "prototype").unwrap_or("")) {
                Some(f) => f,
                None => continue,
            };
        if !more_specific(ret, &fret) {
            continue;
        }
        let (overlap, rule): (Vec<&str>, &str) = if args.len() == fargs.len() {
            (
                args.iter()
                    .zip(fargs.iter())
                    .map(|(a, f)| if more_specific(a, f) { *a } else { f.as_str() })
                    .collect(),
                "B1",
            )
        } else {
            if args.len() < fargs.len() {
                continue;
            }
            let mut overlap: Vec<&str> = (0..fargs.len())
                .map(|i| {
                    if more_specific(args[i], &fargs[i]) {
                        args[i]
                    } else {
                        fargs[i].as_str()
                    }
                })
                .collect();
            let rule = if args.len() == fargs.len() + 1 && key.contains("nothrow_t") {
                overlap.push(args[args.len() - 1]);
                "B3-nothrow"
            } else {
                "B2"
            };
            (overlap, rule)
        };
        let new_proto = build_prototype(&key, ret, &overlap);
        if Json::str(&new_proto) == entry.get("prototype").cloned().unwrap_or(Json::Null) {
            continue;
        }
        let mut new_entry = entry.clone();
        let mut evidence = evidence_of(&new_entry);
        let tag = "round25:msvc-demangle-adjudicate";
        if !evidence.iter().any(|t| t == tag) {
            evidence.push(tag.to_string());
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str("msvc-demangle-adjudicate")),
            ("rule", Json::str(rule)),
            (
                "old_prototype",
                entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            (
                "old_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            (
                "new_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
        ]));
        new_entry.set("prototype", Json::str(&new_proto));
        set_evidence(&mut new_entry, evidence);
        if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
            *e = new_entry;
        }
    }
    changes
}

pub fn apply_demangle_rule(results: &mut Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for (mod_, key) in sorted_entries(results) {
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if !matches!(fs(&entry, "sig_confidence"), Some("low") | Some("none")) {
            continue;
        }
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        if !is_placeholder(&entry, &key) {
            continue;
        }
        let (ret, args) = match demangle_msvc_global(&key) {
            Some(d) => d,
            None => continue,
        };
        let new_proto = build_prototype(&key, ret, &args);
        let mut new_entry = entry.clone();
        let mut evidence = evidence_of(&new_entry);
        let tag = "round10:msvc-demangle";
        if !evidence.iter().any(|t| t == tag) {
            evidence.push(tag.to_string());
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str("msvc-demangle")),
            (
                "old_prototype",
                entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            (
                "old_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("new_tier", Json::str("medium")),
        ]));
        new_entry.set("prototype", Json::str(&new_proto));
        new_entry.set("sig_confidence", Json::str("medium"));
        if fs(&new_entry, "sig_source") == Some("unknown") {
            new_entry.set("sig_source", Json::str("inferred"));
        }
        set_evidence(&mut new_entry, evidence);
        if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
            *e = new_entry;
        }
    }
    changes
}

/// {(target_dll_lower, resolved target_key): [site]} borrowing the
/// callsites from the analyses (same deep-clone spike as
/// layers_internal, cycle 89; key construction and scan order
/// unchanged).
fn sites_by_target<'a>(
    analyses: &'a [Json],
) -> HashMap<(String, String), Vec<&'a Json>> {
    let mut by_dll_ord: HashMap<(String, i64), Option<String>> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_.clone(), ord), fs(e, "key").map(|s| s.to_string()));
            }
        }
    }
    let mut sites: HashMap<(String, String), Vec<&Json>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            let key = fs(cs, "target_key").map(|s| s.to_string());
            let key = match key {
                Some(k) if !dll.is_empty() => k,
                _ => continue,
            };
            let key = if let Some(num) = key.strip_prefix("Ordinal_") {
                match num.parse::<i64>() {
                    Ok(ord) => by_dll_ord
                        .get(&(dll.clone(), ord))
                        .cloned()
                        .flatten()
                        .unwrap_or(key),
                    Err(_) => key,
                }
            } else {
                key
            };
            sites.entry((dll, key)).or_default().push(cs);
        }
    }
    sites
}

fn is_wrapper_shift_site(cs: &Json, argc: i64) -> bool {
    if fi(cs, "argc") != Some(argc) {
        return false;
    }
    let arg_types = cs.get("arg_types").cloned().unwrap_or(Json::Obj(vec![]));
    let hints0 = arg_types.get("0").cloned().unwrap_or(Json::Obj(vec![]));
    if !hints0.truthy() {
        return false;
    }
    let keys_of = |v: &Json| -> HashSet<String> {
        v.fields().iter().map(|(k, _)| k.clone()).collect()
    };
    if keys_of(&hints0) == HashSet::from(["fwd".to_string()]) {
        return false;
    }
    for (pos, hints) in arg_types.fields() {
        let p: i64 = match pos.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if p >= 1 && hints.truthy() && keys_of(hints) != HashSet::from(["fwd".to_string()]) {
            return false;
        }
    }
    true
}

pub fn apply_wrapper_shift_demangle(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let sites_map = sites_by_target(analyses);
    let mut forwarders: HashSet<(String, String)> = HashSet::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if !matches!(e.get("forwarder"), None | Some(Json::Null)) {
                if let Some(k) = fs(e, "key") {
                    forwarders.insert((mod_.clone(), k.to_string()));
                }
            }
        }
    }
    let mut changes = Vec::new();
    for (mod_, key) in sorted_entries(results) {
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        if forwarders.contains(&(mod_.to_lowercase(), key.clone())) {
            continue;
        }
        let (ret, args, is_member, _stat, ctor) = match demangle_msvc(&key) {
            Some(d) => d,
            None => continue,
        };
        let ret = match ret {
            Some(r) if !ctor && !is_member => r,
            _ => continue,
        };
        if is_placeholder(&entry, &key) {
            continue;
        }
        let (fret, fargs) =
            match parse_filed_prototype(fs(&entry, "prototype").unwrap_or("")) {
                Some(f) => f,
                None => continue,
            };
        if fs(&entry, "prototype").unwrap_or("").contains("...") {
            continue;
        }
        if !(1 <= fargs.len() && fargs.len() < args.len()) {
            continue;
        }
        if !more_specific(ret, &fret) {
            continue;
        }
        if args
            .iter()
            .zip(fargs.iter())
            .any(|(a, f)| !more_specific(a, f))
        {
            continue;
        }
        let sites: &[&Json] = sites_map
            .get(&(mod_.to_lowercase(), key.clone()))
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let measured: Vec<&Json> =
            sites.iter().copied().filter(|s| fi(s, "argc").is_some()).collect();
        if measured.is_empty() {
            continue;
        }
        if measured.iter().any(|s| fi(s, "argc") != Some(args.len() as i64)) {
            continue;
        }
        let shift_sites: Vec<&&Json> = measured
            .iter()
            .filter(|s| is_wrapper_shift_site(s, args.len() as i64))
            .collect();
        if shift_sites.is_empty() {
            continue;
        }
        let new_proto = build_prototype(&key, ret, &args);
        if Json::str(&new_proto) == entry.get("prototype").cloned().unwrap_or(Json::Null) {
            continue;
        }
        let mut new_entry = entry.clone();
        let mut evidence = evidence_of(&new_entry);
        let tag = "round26:wrapper-shift-demangle";
        if !evidence.iter().any(|t| t == tag) {
            evidence.push(tag.to_string());
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str("wrapper-shift-demangle")),
            ("rule", Json::str("W1")),
            (
                "old_prototype",
                entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            (
                "old_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            (
                "new_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("sites_measured", Json::int(measured.len() as i64)),
            ("sites_shift", Json::int(shift_sites.len() as i64)),
        ]));
        new_entry.set("prototype", Json::str(&new_proto));
        set_evidence(&mut new_entry, evidence);
        if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
            *e = new_entry;
        }
    }
    changes
}
