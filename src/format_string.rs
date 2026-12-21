//! Format-string evidence (proof catalog P09, cycle 32).
//!
//! A declaration is converted to variadic form only when the
//! image's own call sites prove it: a string literal containing
//! conversion specifiers sits at one consistent argument
//! position, and the caller setup argc tracks the specifier
//! word count across sites with at least two distinct matched
//! word counts.  The callee name is never consulted.  Two
//! consumption models are tested per callee -- A: value
//! varargs (printf-shaped; %f-family and 64-bit integers take
//! two words, %* takes one), B: pointer varargs
//! (scanf-shaped; every specifier one word, %* suppresses) --
//! and the declaration claim is only "fixed part up to the
//! format position, then ...", plus the format position's
//! string type when it was generic.  Specifier types for the
//! variadic slots themselves are not claimed: there is no
//! declaration slot to write them into, %s width is
//! runtime-dependent, and %d/%u differ only in interpretation.

use crate::final_witness::CallSite as FwCallSite;
use crate::infer::{evidence_of, obj, set_evidence};
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedFormat {
    pub words_a: i64,
    pub words_b: i64,
    pub n_specs: i64,
}

/// Parse conversion specifiers.  `None` = no specifier or
/// ambiguous (positional %1$d, trailing %, invalid conversion,
/// unterminated scanset): such literals are not evidence.
pub fn parse_format(text: &str) -> Option<ParsedFormat> {
    let b: Vec<char> = text.chars().collect();
    let (mut words_a, mut words_b, mut n_specs) = (0i64, 0i64, 0i64);
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != '%' {
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i + 1] == '%' {
            i += 2;
            continue;
        }
        let mut j = i + 1;
        // Positional %1$d: correspondence would not be
        // sequential; treat as ambiguous.
        let mut k = j;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k > j && k < b.len() && b[k] == '$' {
            return None;
        }
        while j < b.len() && "-+ #0'".contains(b[j]) {
            j += 1;
        }
        let mut stars = 0i64;
        let mut star_w = false;
        if j < b.len() && b[j] == '*' {
            star_w = true;
            stars += 1;
            j += 1;
        } else {
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        }
        if j < b.len() && b[j] == '.' {
            j += 1;
            if j < b.len() && b[j] == '*' {
                stars += 1;
                j += 1;
            } else {
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
            }
        }
        let mut length = "";
        for cand in ["I64", "I32", "hh", "ll", "h", "l", "I", "w", "z", "t", "j", "L"] {
            let cc: Vec<char> = cand.chars().collect();
            if b[j..].starts_with(&cc) {
                length = cand;
                j += cc.len();
                break;
            }
        }
        if j >= b.len() {
            return None;
        }
        let conv = b[j];
        if conv == '[' {
            let mut k = j + 1;
            if k < b.len() && b[k] == '^' {
                k += 1;
            }
            if k < b.len() && b[k] == ']' {
                k += 1;
            }
            while k < b.len() && b[k] != ']' {
                k += 1;
            }
            if k >= b.len() {
                return None;
            }
            j = k;
        } else if !"diouxXeEfFgGaAcspnSC".contains(conv) {
            return None;
        }
        n_specs += 1;
        if "eEfFgGaA".contains(conv)
            || (matches!(length, "ll" | "I64" | "j") && "diouxX".contains(conv))
        {
            words_a += 2 + stars;
        } else {
            words_a += 1 + stars;
        }
        if !star_w {
            words_b += 1;
        }
        i = j + 1;
    }
    if n_specs == 0 {
        None
    } else {
        Some(ParsedFormat {
            words_a,
            words_b,
            n_specs,
        })
    }
}

struct SiteRec {
    pos: i64,
    utf16: bool,
    argc: Option<i64>,
    words_a: i64,
    words_b: i64,
}

const GENERIC_TAIL: &[&str] = &[
    "DWORD", "LPVOID", "LPCVOID", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR",
    "void *", "void*",
];
const STRING_T: &[&str] = &["LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR"];
const GENERIC: &[&str] = &["DWORD", "LPVOID", "void *", "void*"];

/// Apply the format-variadic gate (preregistration, cycle 32).
/// Returns change records; held candidates are recorded with
/// their reason so the census denominator stays visible.
pub fn apply_format_variadic(
    results: &mut Json,
    callsites: &[FwCallSite],
) -> (Vec<Json>, Vec<Json>) {
    let mut by_callee: BTreeMap<(String, String), Vec<SiteRec>> =
        BTreeMap::new();
    for cs in callsites {
        for (pos, lit) in &cs.arg_format_literals {
            if lit.truncated {
                continue;
            }
            if let Some(p) = parse_format(&lit.text) {
                by_callee
                    .entry((
                        cs.target_dll.to_lowercase(),
                        cs.target_key_resolved.clone(),
                    ))
                    .or_default()
                    .push(SiteRec {
                        pos: *pos,
                        utf16: lit.utf16,
                        argc: cs.argc,
                        words_a: p.words_a,
                        words_b: p.words_b,
                    });
            }
        }
    }
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for ((dll, key), recs) in &by_callee {
        if recs.len() < 3 {
            continue;
        }
        let mut hold = |reason: &str| {
            held.push(obj(vec![
                ("module", Json::str(dll)),
                ("export", Json::str(key)),
                ("mechanism", Json::str("format-variadic")),
                ("reason", Json::str(reason)),
                ("format_sites", Json::int(recs.len() as i64)),
            ]));
        };
        // Single position and single width across all sites.
        let positions: BTreeSet<i64> = recs.iter().map(|r| r.pos).collect();
        let widths: BTreeSet<bool> = recs.iter().map(|r| r.utf16).collect();
        if positions.len() != 1 || widths.len() != 1 {
            hold("position-or-width-not-single");
            continue;
        }
        let pos = *positions.iter().next().unwrap();
        let utf16 = *widths.iter().next().unwrap();
        let known: Vec<&SiteRec> =
            recs.iter().filter(|r| r.argc.is_some()).collect();
        let mut model_ok: Option<(&str, i64)> = None;
        for model in ["a", "b"] {
            let words = |r: &SiteRec| {
                if model == "a" {
                    r.words_a
                } else {
                    r.words_b
                }
            };
            let matched: Vec<&&SiteRec> = known
                .iter()
                .filter(|r| r.argc == Some(pos + 1 + words(r)))
                .collect();
            let distinct_matched: BTreeSet<i64> =
                matched.iter().map(|r| words(r)).collect();
            if matched.len() >= 3
                && distinct_matched.len() >= 2
                && !known.is_empty()
                && (matched.len() as f64) / (known.len() as f64) >= 0.8
            {
                model_ok = Some((model, matched.len() as i64));
                break;
            }
        }
        let Some((model, n_matched)) = model_ok else {
            hold("no-model-fit");
            continue;
        };
        // Locate the declaration.
        let Some(entry) = results
            .fields_mut()
            .iter_mut()
            .find(|(m, _)| m.to_lowercase() == *dll)
            .and_then(|(_, entries)| {
                entries
                    .fields_mut()
                    .iter_mut()
                    .find(|(k, _)| k == key)
                    .map(|(_, e)| e)
            })
        else {
            hold("not-in-decls");
            continue;
        };
        if entry.get("export_kind").and_then(|v| v.as_str()) == Some("data") {
            hold("data-export");
            continue;
        }
        let proto = entry
            .get("prototype")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if proto.contains("...") {
            hold("already-variadic");
            continue;
        }
        let (ret, types, _argc) = parse_prototype(proto.trim_end_matches(';'));
        let Some(ret) = ret else {
            hold("proto-parse");
            continue;
        };
        // Parameter types as filed (strip " aN" names).
        let types: Vec<String> = types
            .iter()
            .map(|t| {
                let t = t.trim();
                match t.rsplit_once(' ') {
                    Some((head, tail))
                        if tail.starts_with('a')
                            && tail[1..].chars().all(|c| c.is_ascii_digit())
                            && !tail[1..].is_empty() =>
                    {
                        head.trim().to_string()
                    }
                    _ => t.to_string(),
                }
            })
            .collect();
        if (types.len() as i64) < pos + 1 {
            hold("decl-argc<=pos");
            continue;
        }
        if types[(pos as usize) + 1..]
            .iter()
            .any(|t| !GENERIC_TAIL.contains(&t.as_str()))
        {
            hold("concrete-tail");
            continue;
        }
        let fmt_t = types[pos as usize].as_str();
        let new_fmt = if GENERIC.contains(&fmt_t) {
            if utf16 {
                "LPCWSTR"
            } else {
                "LPCSTR"
            }
        } else if STRING_T.contains(&fmt_t) {
            fmt_t
        } else {
            hold("format-pos-type");
            continue;
        };
        let mut fixed: Vec<String> = types[..pos as usize].to_vec();
        fixed.push(new_fmt.to_string());
        let fixed_named: Vec<String> = fixed
            .iter()
            .enumerate()
            .map(|(i, t)| format!("{t} a{i}"))
            .collect();
        let new_proto =
            format!("{ret} {key}({}, ...);", fixed_named.join(", "));
        if new_proto == proto {
            hold("no-change");
            continue;
        }
        entry.set("prototype", Json::str(&new_proto));
        let mut ev = evidence_of(entry);
        ev.push(format!(
            "callsites:format-variadic-pos{pos}-{}-model{model}-sites{}-matched{n_matched}",
            if utf16 { "w" } else { "a" },
            recs.len()
        ));
        ev.push(format!(
            "arg{pos}:format-string-{}",
            if utf16 { "w" } else { "a" }
        ));
        set_evidence(entry, ev);
        changes.push(obj(vec![
            ("module", Json::str(dll)),
            ("export", Json::str(key)),
            ("mechanism", Json::str("format-variadic")),
            ("old_prototype", Json::str(&proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("format_pos", Json::int(pos)),
            ("utf16", Json::Bool(utf16)),
            ("model", Json::str(model)),
            ("format_sites", Json::int(recs.len() as i64)),
            ("argc_known", Json::int(known.len() as i64)),
            ("matched", Json::int(n_matched)),
        ]));
    }
    (changes, held)
}

#[cfg(test)]
mod tests {
    use super::parse_format;

    #[test]
    fn specifier_words() {
        let p = parse_format("%s %d %% %08x").unwrap();
        assert_eq!((p.words_a, p.words_b, p.n_specs), (3, 3, 3));
        // %f: double promotion (2 words) vs scanf pointer (1).
        let p = parse_format("%f").unwrap();
        assert_eq!((p.words_a, p.words_b), (2, 1));
        // %I64d / %lld: 2 words value, 1 pointer.
        let p = parse_format("%I64d %lld %ld %hu").unwrap();
        assert_eq!((p.words_a, p.words_b), (6, 4));
        // %*d: width argument (printf) vs suppression (scanf).
        let p = parse_format("%*d %.*f").unwrap();
        assert_eq!((p.words_a, p.words_b), (5, 1));
        // scanset, %hs, %S, %p, %n.
        let p = parse_format("%[^\\n] %hs %S %p %n").unwrap();
        assert_eq!((p.words_a, p.words_b, p.n_specs), (5, 5, 5));
    }

    #[test]
    fn ambiguous_is_none() {
        assert!(parse_format("no specifiers").is_none());
        assert!(parse_format("100%%").is_none());
        assert!(parse_format("%1$d").is_none());
        assert!(parse_format("trailing %").is_none());
        assert!(parse_format("%q").is_none());
        assert!(parse_format("%[abc").is_none());
    }
}
