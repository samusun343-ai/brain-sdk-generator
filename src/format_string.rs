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
//!
//! Cycle 237 (P89) adds a record-only occurrence extractor:
//! every format-like string run in the module bytes (the
//! cycle-234 census definition) with its section, width,
//! strict-parse verdict and conversion-class counts, plus the
//! literal RVA on call-site format literals so consumed and
//! unconsumed occurrences can be told apart by identity.  No
//! type decision reads the occurrence record; it is the
//! denominator for any future residual-format predicate, whose
//! validation still needs a design-unused holdout.

use crate::final_witness::CallSite as FwCallSite;
use crate::infer::{evidence_of, obj, set_evidence};
use crate::model::{parse_prototype, Json};
use crate::pe::PEFile;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedFormat {
    pub words_a: i64,
    pub words_b: i64,
    pub n_specs: i64,
    /// Conversion-class counts: str/int/uint/hexoct/float/char/
    /// ptr/n/scan.  Record-only classification (cycle 237); the
    /// variadic gate reads only the word counts above.
    pub classes: BTreeMap<&'static str, i64>,
}

/// Parse conversion specifiers.  `None` = no specifier or
/// ambiguous (positional %1$d, trailing %, invalid conversion,
/// unterminated scanset): such literals are not evidence.
pub fn parse_format(text: &str) -> Option<ParsedFormat> {
    let b: Vec<char> = text.chars().collect();
    let (mut words_a, mut words_b, mut n_specs) = (0i64, 0i64, 0i64);
    let mut classes: BTreeMap<&'static str, i64> = BTreeMap::new();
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
        let class = match conv {
            '[' => "scan",
            's' | 'S' => "str",
            'd' | 'i' => "int",
            'u' => "uint",
            'o' | 'x' | 'X' => "hexoct",
            'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a' | 'A' => "float",
            'c' | 'C' => "char",
            'p' => "ptr",
            'n' => "n",
            _ => "",
        };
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
        *classes.entry(class).or_default() += 1;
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
            classes,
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

/// One format-like string occurrence in module bytes (P89,
/// cycle 237, record-only).  Identity is (module, offset,
/// width); `rva` is the same point in RVA space when the run
/// starts inside a section's raw data.  The run text itself is
/// not stored: classification only.
#[derive(Debug, Clone, PartialEq)]
pub struct FormatOccurrence {
    pub offset: i64,
    pub rva: Option<i64>,
    pub utf16: bool,
    /// Section containing the run start, or "none".
    pub section: String,
    /// Run length in characters (ASCII bytes / UTF-16 units).
    pub run_len: i64,
    /// `parse_format` accepts the run (P09-strict).  Loose-only
    /// occurrences match the census shape but are not P09 input.
    pub strict: bool,
    pub specs: i64,
    pub words_a: i64,
    pub words_b: i64,
    pub classes: BTreeMap<&'static str, i64>,
}

/// Loose census shape (cycle 234 definition): a conversion
/// specifier `%[-+ #0-9.*lh]*[diouxXeEfFgGcsSp]` somewhere in
/// the run.  Deliberately weaker than `parse_format`: `%%`
/// alone does not count, but an invalid tail elsewhere does
/// not disqualify the run.
fn has_loose_conv(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            let mut k = i + 1;
            while k < s.len() && b"-+ #0123456789.*lh".contains(&s[k]) {
                k += 1;
            }
            if k < s.len() && b"diouxXeEfFgGcsSp".contains(&s[k]) {
                return true;
            }
            i = k.max(i + 1);
        } else {
            i += 1;
        }
    }
    false
}

/// Scan module bytes for format-like occurrences: maximal
/// printable ASCII runs (>= 4) and UTF-16LE printable runs
/// (>= 4 units) containing a loose conversion specifier, over
/// the whole PE byte string (headers and resources included;
/// code bytes can form false runs, so this is an upper-bound
/// denominator, never evidence by itself).  ASCII occurrences
/// come first, then UTF-16, each in offset order.
pub fn scan_format_occurrences(pe: &PEFile, data: &[u8]) -> Vec<FormatOccurrence> {
    let section_of = |off: usize| -> (String, Option<i64>) {
        for s in &pe.sections {
            let lo = s.raw_offset as usize;
            let hi = lo + s.raw_size as usize;
            if off >= lo && off < hi {
                return (
                    s.name.clone(),
                    Some(s.virtual_address as i64 + (off - lo) as i64),
                );
            }
        }
        ("none".to_string(), None)
    };
    let mut out = Vec::new();
    let mut push = |offset: usize, utf16: bool, text: &str| {
        let (section, rva) = section_of(offset);
        let parsed = parse_format(text);
        out.push(FormatOccurrence {
            offset: offset as i64,
            rva,
            utf16,
            section,
            run_len: text.chars().count() as i64,
            strict: parsed.is_some(),
            specs: parsed.as_ref().map(|p| p.n_specs).unwrap_or(0),
            words_a: parsed.as_ref().map(|p| p.words_a).unwrap_or(0),
            words_b: parsed.as_ref().map(|p| p.words_b).unwrap_or(0),
            classes: parsed.map(|p| p.classes).unwrap_or_default(),
        });
    };
    let mut i = 0;
    while i < data.len() {
        if (0x20..0x7f).contains(&data[i]) {
            let start = i;
            while i < data.len() && (0x20..0x7f).contains(&data[i]) {
                i += 1;
            }
            if i - start >= 4 && has_loose_conv(&data[start..i]) {
                let text: String =
                    data[start..i].iter().map(|&b| b as char).collect();
                push(start, false, &text);
            }
        } else {
            i += 1;
        }
    }
    let mut j = 0;
    while j + 1 < data.len() {
        if (0x20..0x7f).contains(&data[j]) && data[j + 1] == 0 {
            let start = j;
            let mut buf = Vec::new();
            while j + 1 < data.len()
                && (0x20..0x7f).contains(&data[j])
                && data[j + 1] == 0
            {
                buf.push(data[j]);
                j += 2;
            }
            if buf.len() >= 4 && has_loose_conv(&buf) {
                let text: String = buf.iter().map(|&b| b as char).collect();
                push(start, true, &text);
            }
        } else {
            j += 1;
        }
    }
    out
}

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
    use super::{parse_format, scan_format_occurrences};
    use crate::pe::{PEFile, Section};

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
    #[test]
    fn specifier_classes() {
        let p = parse_format("%s %d %u %x %f %c %p %n %[^a]").unwrap();
        assert_eq!(p.classes.get("str"), Some(&1));
        assert_eq!(p.classes.get("int"), Some(&1));
        assert_eq!(p.classes.get("uint"), Some(&1));
        assert_eq!(p.classes.get("hexoct"), Some(&1));
        assert_eq!(p.classes.get("float"), Some(&1));
        assert_eq!(p.classes.get("char"), Some(&1));
        assert_eq!(p.classes.get("ptr"), Some(&1));
        assert_eq!(p.classes.get("n"), Some(&1));
        assert_eq!(p.classes.get("scan"), Some(&1));
        assert_eq!(p.classes.values().sum::<i64>(), p.n_specs);
    }

    fn pe_with_sections(sections: Vec<Section>) -> PEFile {
        PEFile {
            machine: 0,
            characteristics: 0,
            timestamp: 0,
            image_base: 0,
            entry_rva: 0,
            subsystem: 0,
            subsystem_major: 0,
            subsystem_minor: 0,
            image_major: 0,
            image_minor: 0,
            sections,
            exports: Vec::new(),
            export_base: 0,
            export_dll_name: String::new(),
            imports: Vec::new(),
            has_resources: false,
            has_debug: false,
            data_directories: Vec::new(),
        }
    }

    fn section(name: &str, va: u32, raw_offset: u32, raw_size: u32) -> Section {
        Section {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: raw_size,
            raw_size,
            raw_offset,
            characteristics: 0,
        }
    }

    #[test]
    fn occurrence_scan_attribution() {
        // Layout: header gap, .rdata ASCII strict, %% only,
        // short run, loose-only (positional), UTF-16 strict,
        // invalid conversion.  Separators are NUL bytes.
        let mut data: Vec<u8> = vec![0; 16];
        let rdata_off = data.len();
        data.extend_from_slice(b"value=%d name=%s\0");
        data.extend_from_slice(b"100%% done\0");
        data.extend_from_slice(b"%d\0");
        data.extend_from_slice(b"pos %1$d here\0");
        // Extra NUL: otherwise the UTF-16 scan starts one unit
        // early on the trailing ASCII byte + NUL pair.
        data.push(0);
        let wide_off = data.len();
        for b in b"wide %08x!" {
            data.push(*b);
            data.push(0);
        }
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(b"bad %q conv\0");
        let pe = pe_with_sections(vec![section(
            ".rdata",
            0x2000,
            rdata_off as u32,
            (data.len() - rdata_off) as u32,
        )]);
        let occ = scan_format_occurrences(&pe, &data);
        // Exactly: ASCII strict, loose-only positional, UTF-16
        // strict.  %% only, the 2-char run and %q are excluded;
        // the UTF-16 run is not double-counted as ASCII.
        assert_eq!(occ.len(), 3, "{occ:?}");
        assert_eq!(occ[0].offset, rdata_off as i64);
        assert_eq!(occ[0].rva, Some(0x2000));
        assert!(!occ[0].utf16 && occ[0].strict);
        assert_eq!(occ[0].section, ".rdata");
        assert_eq!(occ[0].specs, 2);
        assert_eq!(occ[0].classes.get("int"), Some(&1));
        assert_eq!(occ[0].classes.get("str"), Some(&1));
        // Positional %1$d: loose census shape, strict-rejected.
        assert!(!occ[1].utf16 && !occ[1].strict);
        assert_eq!(occ[1].specs, 0);
        assert!(occ[1].classes.is_empty());
        assert_eq!(occ[2].offset, wide_off as i64);
        assert!(occ[2].utf16 && occ[2].strict);
        assert_eq!(occ[2].classes.get("hexoct"), Some(&1));
        assert_eq!(
            occ[2].rva,
            Some(0x2000 + (wide_off - rdata_off) as i64)
        );
    }

    #[test]
    fn occurrence_outside_sections() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(b"head %s tail\0");
        let pe = pe_with_sections(vec![section(".text", 0x1000, 0x100, 0x10)]);
        let occ = scan_format_occurrences(&pe, &data);
        assert_eq!(occ.len(), 1);
        assert_eq!(occ[0].section, "none");
        assert_eq!(occ[0].rva, None);
        assert!(occ[0].strict);
    }
}
