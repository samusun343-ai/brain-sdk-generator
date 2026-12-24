//! Kit verification: Rust port of `sdk/verify.py`.
//!
//! Checks manifest/def/header consistency, provenance, coverage
//! records, and compiles every header with clang for the WinCE
//! ARM target.  Optionally checks an old kit's exports are a
//! subset of the new kit (modulo provenance exclusions).

use crate::model::Json;
use crate::sha256::sha256_hex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const CLANG_FLAGS: [&str; 6] = [
    "--target=armv5te-none-eabi",
    "-march=armv5te",
    "-mfloat-abi=soft",
    "-ffreestanding",
    "-fshort-wchar",
    "-fsyntax-only",
];

fn norm_path(p: &str) -> String {
    let replaced = p.replace('/', "\\");
    let mut out = String::new();
    let mut prev = false;
    for c in replaced.chars() {
        if c == '\\' {
            if prev {
                continue;
            }
            prev = true;
        } else {
            prev = false;
        }
        out.push(c);
    }
    out.to_lowercase()
}

fn read_text_lossy(path: &Path) -> String {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn path_stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `(library, [(name, ordinal, noname, data)])`
pub fn parse_def(text: &str) -> (String, Vec<(String, u32, bool, bool)>) {
    let mut library = String::new();
    let mut exports = Vec::new();
    let mut in_exports = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("LIBRARY") {
            if let Some((_, rest)) = line.split_once(char::is_whitespace) {
                library = rest.trim().to_string();
            }
        } else if line == "EXPORTS" {
            in_exports = true;
        } else if in_exports && !line.is_empty() && !line.starts_with(';') {
            // ^(\S+)\s+@(\d+)(?:\s+NONAME)?
            let mut parts = line.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("").trim_start();
            if let Some(rest) = rest.strip_prefix('@') {
                let digits: String =
                    rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    if let Ok(ordinal) = digits.parse::<u32>() {
                        exports.push((
                            name.to_string(),
                            ordinal,
                            line.contains("NONAME"),
                            line.split_whitespace().any(|t| t == "DATA"),
                        ));
                    }
                }
            }
        }
    }
    (library, exports)
}

fn find_ident_before(rest: &str, punct: char) -> Option<String> {
    // \b([A-Za-z_][A-Za-z0-9_]*)\s*<punct>
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric()
                    || bytes[i] == b'_')
            {
                i += 1;
            }
            let mut j = i;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] as char == punct {
                return Some(rest[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

fn header_declarations(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let rest = match line.strip_prefix("extern ") {
            Some(r) => r,
            None => continue,
        };
        if let Some(name) = find_ident_before(rest, '(') {
            names.push(name);
            continue;
        }
        if let Some(name) = find_ident_before(rest, '[') {
            names.push(name);
        }
    }
    names
}

/// Structured summary of one `extern ...;` declaration line:
/// (declared name, return type, parameter types).  Parameter
/// types are the type part of each parameter (name stripped);
/// `...` stays, a `(void)` list is empty, data arrays give
/// return type "unsigned char" and no parameters.  Shared by
/// the generator (manifest export_prototypes) and verify
/// (recomputed from the header text), so a swapped ordinal,
/// argc or type in either def or header disagrees with the
/// recorded summary.
pub fn decl_summary(line: &str) -> Option<(String, String, Vec<String>)> {
    let line = line.trim();
    let rest = line.strip_prefix("extern ")?.trim_start();
    if rest.starts_with('"') {
        return None;
    }
    if let Some(name) = find_ident_before(rest, '[') {
        // Data array: extern unsigned char NAME[];
        let ret = rest[..rest.find(&name)?].trim().to_string();
        return Some((name, ret, Vec::new()));
    }
    let name = find_ident_before(rest, '(')?;
    let ret = rest[..rest.find(&name)?].trim().to_string();
    let open = rest.find('(')?;
    let close = rest.rfind(')')?;
    if close <= open {
        return None;
    }
    let inner = rest[open + 1..close].trim();
    let mut types = Vec::new();
    if !inner.is_empty() && inner != "void" {
        for param in split_top_level_commas(inner) {
            let param = param.trim();
            if param == "..." {
                types.push("...".to_string());
                continue;
            }
            let toks: Vec<&str> = param.split_whitespace().collect();
            let ty = if toks.len() >= 2 {
                toks[..toks.len() - 1].join(" ")
            } else {
                param.to_string()
            };
            types.push(ty);
        }
    }
    Some((name, ret, types))
}

/// Declaration lines of a header keyed by declared name.
fn header_decl_lines(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("extern ") && !line.starts_with("extern \"") {
            if let Some((name, _, _)) = decl_summary(line) {
                out.insert(name, line.to_string());
            }
        }
    }
    out
}

fn naming_pairs(text: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.trim().starts_with("extern ") {
            pairs.push((block.join("\n"), line.trim().to_string()));
            block = Vec::new();
        } else {
            block.push(line);
        }
    }
    pairs
}

/// Parse a sig-marking comment line: (`"inferred"` /
/// `"unknown"`, tier when the line carries one).  Both the
/// current `argc-confidence=<tier>` form (cycle 293) and the
/// older bare `(<tier>, evidence…)` form are accepted; the
/// tierless UNKNOWN forms (duplicate-normalized, placeholder,
/// no-evidence) return `None` for the tier.
fn parse_sig_mark(line: &str) -> Option<(&'static str, Option<String>)> {
    let line = line.trim();
    let (kind, rest) = if let Some(rest) = line.strip_prefix("/* INFERRED") {
        ("inferred", rest)
    } else if let Some(rest) = line.strip_prefix("/* UNKNOWN SIGNATURE") {
        ("unknown", rest)
    } else {
        return None;
    };
    let tier = if let Some(idx) = rest.find("argc-confidence=") {
        let v: String = rest[idx + "argc-confidence=".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '/')
            .collect();
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    } else if let Some(inner) = rest.trim_start().strip_prefix('(') {
        let v: String = inner
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '/')
            .collect();
        if matches!(v.as_str(), "high" | "medium" | "low" | "none" | "n/a")
            && inner[v.len()..].starts_with(',')
        {
            Some(v)
        } else {
            None
        }
    } else {
        None
    };
    Some((kind, tier))
}

/// Parsed head of a header INTERVAL line (display only; see
/// generate::interval_comment).  The type-class sets after the
/// head are captured verbatim (cycle 321 / P157) and compared
/// with the rendering of the manifest type_class_sets; their
/// slot arithmetic is checked in the axes consistency check.
#[derive(Debug, PartialEq)]
struct IntervalMark {
    data: bool,
    lower: i64,
    declared: i64,
    width: i64,
    upper: String,
    variadic: bool,
    powerless: bool,
    type_classes: String,
}

fn parse_interval_mark(line: &str) -> Option<IntervalMark> {
    let line = line.trim();
    let rest = line.strip_prefix("/* INTERVAL:")?;
    if rest.trim_start().starts_with("data export") {
        return Some(IntervalMark {
            data: true,
            lower: 0,
            declared: 0,
            width: 0,
            upper: String::new(),
            variadic: false,
            powerless: false,
            type_classes: String::new(),
        });
    }
    let num_after = |key: &str| -> Option<i64> {
        let idx = rest.find(key)?;
        let tail = &rest[idx + key.len()..];
        let digits: String = tail
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        digits.parse().ok()
    };
    let upper = {
        let idx = rest.find("upper=")?;
        rest[idx + "upper=".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect::<String>()
    };
    let type_classes = match rest.find("type-classes ") {
        Some(idx) => {
            let tail = &rest[idx + "type-classes ".len()..];
            let end = tail.find(" (see README").unwrap_or(tail.len());
            tail[..end].trim().to_string()
        }
        None => String::new(),
    };
    Some(IntervalMark {
        data: false,
        lower: num_after("body-use>=")?,
        declared: num_after("declared=")?,
        width: num_after("width=")?,
        upper,
        variadic: rest.contains("; variadic: declared is the fixed part"),
        powerless: rest.contains("; powerless: unknown placeholder"),
        type_classes,
    })
}


/// Naming-comment form classification (cycle 321 / P157): the
/// header NAMING block's first line encodes the naming status
/// the manifest counts aggregate (named / pending-v3 / unknown /
/// unparseable / data), so the counts are recomputable from the
/// header surface.  Unknown-status exports carry one of four
/// comment forms (placeholder, trusted-unknown, split-adjudicated,
/// duplicate-name canonical).  Unrecognized forms return "other"
/// and disable the counts check (older comment vocabulary).
fn naming_form(line: &str) -> Option<&'static str> {
    let line = line.trim();
    if line.starts_with("/* NAMING-PENDING") {
        return Some("pending");
    }
    if !line.starts_with("/* NAMING-GENERATED") {
        return None;
    }
    if line.contains("names are evidence-derived") {
        Some("evidence")
    } else if line.contains("placeholder prototype kept as-is") {
        Some("none")
    } else if line.contains("could not be parsed") {
        Some("unparseable")
    } else if line.contains("-- data export") {
        Some("data")
    } else if line.contains("trusted-unknown rule") {
        Some("trusted")
    } else if line.contains("split-adjudication rule") {
        Some("split")
    } else if line.contains("duplicate-name canonical form") {
        Some("dupcanon")
    } else {
        Some("other")
    }
}

/// A NAMING block parameter line `a<i> -> <name> [<kind>, ...]`.
/// Returns Some(is_varargs) for such lines.  counts.
/// naming_params_renamed is the arrow total minus varargs arrows
/// (generate counts renamed params excluding unknown/varargs/
/// pending kinds; unknown/pending params carry no arrow line).
fn naming_arrow(line: &str) -> Option<bool> {
    let line = line.trim();
    let rest = line.strip_prefix('a')?;
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || !rest[digits..].starts_with(" -> ") {
        return None;
    }
    let tail = &rest[digits + 4..];
    let bracket = tail.find(" [")?;
    if tail[..bracket].contains(char::is_whitespace) {
        return None;
    }
    Some(tail[bracket + 2..].starts_with("varargs,"))
}

/// Observed-annotation line (cycle 320 / P156 display surface,
/// cycle 335 / P168 negative-code, cycle 350 / P180 argument
/// direction, cycle 363 / P190 argument loop-count,
/// cycle 364 / P191 argument unread-overwrite, cycle 365 /
/// P192 return constant-selection): returns
/// (kind, arg position) with kind "compare-chain" /
/// "bounds-check" / "data" / "negcode" / "dir-read" /
/// "dir-write" / "loop-count" / "unread-ow" / "sel-const".
/// Placement is
/// checked against
/// the declaration the line precedes (cycle 321 / P157).
fn annotation_mark(line: &str) -> Option<(&'static str, Option<i64>)> {
    let line = line.trim();
    for kind in ["compare-chain", "bounds-check"] {
        let prefix = format!("/* OBSERVED ARG DOMAIN ({kind}): arg");
        if let Some(rest) = line.strip_prefix(&prefix) {
            let digits: String =
                rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            return Some((
                if kind == "compare-chain" {
                    "compare-chain"
                } else {
                    "bounds-check"
                },
                digits.parse().ok(),
            ));
        }
    }
    for (label, kind) in
        [("read-only", "dir-read"), ("write-only", "dir-write")]
    {
        let prefix =
            format!("/* OBSERVED ARG DIRECTION ({label}):");
        if let Some(rest) = line.strip_prefix(&prefix) {
            // "... through argN (K deref ...": position after
            // "through arg".
            let pos = rest
                .split("through arg")
                .nth(1)
                .map(|tail| {
                    tail.chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                })
                .and_then(|d| d.parse().ok());
            return Some((kind, pos));
        }
    }
    if let Some(rest) =
        line.strip_prefix("/* OBSERVED ARG LOOP-COUNT: arg")
    {
        let digits: String =
            rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        return Some(("loop-count", digits.parse().ok()));
    }
    if let Some(rest) =
        line.strip_prefix("/* OBSERVED ARG UNREAD-OVERWRITE: arg")
    {
        let digits: String =
            rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        return Some(("unread-ow", digits.parse().ok()));
    }
    if line.starts_with("/* DATA OBSERVED:") {
        return Some(("data", None));
    }
    if line.starts_with("/* OBSERVED RETURN DOMAIN (negative-code):") {
        return Some(("negcode", None));
    }
    if line.starts_with(
        "/* OBSERVED RETURN SELECTION (constant-pair):",
    ) {
        return Some(("sel-const", None));
    }
    None
}

/// First integer stated after `label` in `text`, if any.
fn stated_int_after(text: &str, label: &str) -> Option<i64> {
    let idx = text.find(label)?;
    let tail = text[idx + label.len()..].trim_start();
    let digits: String = tail
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}
fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if ch == ',' && depth == 0 {
            parts.push(cur.clone());
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur);
    }
    parts
}

fn decl_param_names(decl: &str) -> Vec<String> {
    let open = match decl.find('(') {
        Some(i) => i,
        None => return Vec::new(),
    };
    let close = match decl.rfind(')') {
        Some(i) if i > open => i,
        _ => return Vec::new(),
    };
    // \(\s*\*\s*([A-Za-z_]\w*)\s*\) for function-pointer params is
    // handled per chunk below; the outer regex is \((.*)\)\s*;?\s*$
    let tail = decl[close + 1..].trim();
    if !tail.is_empty() && tail != ";" {
        return Vec::new();
    }
    let inner = decl[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Vec::new();
    }
    let mut names = Vec::new();
    for chunk in split_top_level_commas(inner) {
        let chunk = chunk.trim();
        if chunk == "..." {
            continue;
        }
        if chunk.contains('(') {
            if let Some(name) = fp_param_name(chunk) {
                names.push(name);
            }
            continue;
        }
        let toks = identifiers(chunk);
        if let Some(last) = toks.last() {
            names.push(last.clone());
        }
    }
    names
}

fn fp_param_name(chunk: &str) -> Option<String> {
    let bytes = chunk.as_bytes();
    for start in 0..bytes.len() {
        if bytes[start] != b'(' {
            continue;
        }
        let mut i = start + 1;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'*' {
            continue;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && ((bytes[i] as char).is_ascii_alphanumeric()
                || bytes[i] == b'_')
        {
            i += 1;
        }
        if i == name_start {
            continue;
        }
        let name = &chunk[name_start..i];
        if !(name.chars().next().unwrap().is_ascii_alphabetic()
            || name.starts_with('_'))
        {
            continue;
        }
        let mut j = i;
        while j < bytes.len() && (bytes[j] as char).is_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b')' {
            return Some(name.to_string());
        }
    }
    None
}

fn identifiers(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric()
                    || bytes[i] == b'_')
            {
                i += 1;
            }
            out.push(s[start..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}

fn is_placeholder_name(name: &str) -> bool {
    name.len() > 1
        && name.starts_with('a')
        && name[1..].bytes().all(|b| b.is_ascii_digit())
}

fn which(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return if p.exists() { Some(p) } else { None };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = candidate.metadata() {
                    if meta.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
            }
            return Some(candidate);
        }
    }
    None
}

fn glob_headers(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().map(|e| e == "h").unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn glob_defs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().map(|e| e == "def").unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn find_includes(text: &str) -> HashSet<String> {
    // #include\s+"([^"]+)"
    let mut out = HashSet::new();
    let mut rest = text;
    while let Some(idx) = rest.find("#include") {
        let after = &rest[idx + "#include".len()..];
        let after_trim = after.trim_start();
        if after_trim.len() < after.len() && after_trim.starts_with('"') {
            if let Some(end) = after_trim[1..].find('"') {
                out.insert(after_trim[1..1 + end].to_string());
            }
        }
        rest = &rest[idx + 1..];
    }
    out
}

fn json_i64(v: Option<&Json>) -> i64 {
    v.and_then(|x| x.as_i64()).unwrap_or(0)
}

fn json_str(v: Option<&Json>) -> String {
    v.and_then(|x| x.as_str()).unwrap_or("").to_string()
}

pub fn verify_kit(
    kit_dir: &str,
    old_kit: Option<&str>,
    clang_arg: &str,
) -> (bool, Vec<String>) {
    let mut clang = clang_arg.to_string();
    if which(&clang).is_none() && clang == "clang-18" {
        let mut candidates = vec!["clang".to_string()];
        for n in (14..=30).rev() {
            candidates.push(format!("clang-{n}"));
        }
        for cand in candidates {
            if which(&cand).is_some() {
                clang = cand;
                break;
            }
        }
    }
    let kit = Path::new(kit_dir);
    let mut failures: Vec<String> = Vec::new();
    let manifest_path = kit.join("manifest.json");
    if !manifest_path.exists() {
        return (false, vec!["manifest.json missing".into()]);
    }
    let manifest = match std::fs::read_to_string(&manifest_path)
        .map_err(|e| e.to_string())
        .and_then(|text| Json::parse(&text))
    {
        Ok(m) => m,
        Err(exc) => {
            return (
                false,
                vec![format!("manifest.json does not parse: {exc}")],
            )
        }
    };
    let counts = manifest.get("counts").cloned().unwrap_or(Json::Obj(Vec::new()));
    let modules: Vec<Json> = manifest
        .get("modules")
        .and_then(|v| v.as_arr())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    if modules.is_empty() {
        failures.push("manifest lists no modules".into());
    }
    let mut total_def = 0usize;
    let mut total_hdr = 0usize;
    // Kit-wide annotation totals (cycle 305 / P145): individual
    // annotation lines were previously unchecked, so deleting
    // or editing one passed verify.  Totals are compared with
    // the manifest counts after the module loop.
    let mut total_noname = 0usize;
    let mut total_stub_tagged = 0usize;
    let mut total_format_variadic = 0usize;
    let mut total_data_export_notes = 0usize;
    let mut total_data_size_notes = 0usize;
    let mut total_forwarder_notes = 0usize;
    let mut total_interval_marks = 0usize;
    let mut total_arg_domain_cc = 0usize;
    let mut total_arg_domain_bnd = 0usize;
    let mut total_data_observed = 0usize;
    let mut total_return_negcode = 0usize;
    let mut total_arg_dir_read = 0usize;
    let mut total_arg_dir_write = 0usize;
    let mut total_arg_loop_count = 0usize;
    let mut total_arg_unread_ow = 0usize;
    let mut total_return_sel_const = 0usize;
    // Residual-surface totals (cycle 321 / P157): naming-comment
    // forms, renamed-parameter arrows, GHIDRA/RETIRED lines,
    // callsite/dup-normalized sig-mark tags, annotation block
    // order, and DATA SIZE notes per module.  All are compared
    // with manifest counts/rows after the module loop; none of
    // them feeds a type/argc/ordinal decision.
    let mut naming_forms: HashMap<&'static str, usize> = HashMap::new();
    let mut total_naming_arrows = 0usize;
    let mut total_naming_varargs_arrows = 0usize;
    let mut total_ghidra_notes = 0usize;
    let mut total_retired_notes = 0usize;
    let mut total_callsite_marks = 0usize;
    let mut total_dup_normalized_marks = 0usize;
    let mut annotation_order_violations = 0usize;
    let mut data_size_notes: HashMap<String, Vec<(String, i64, i64)>> =
        HashMap::new();
    let mut new_names: HashMap<String, HashSet<String>> = HashMap::new();
    for module in &modules {
        let name = json_str(module.get("name"));
        let stem = match name.rsplit_once('.') {
            Some((stem, _)) => stem.to_string(),
            None => name.clone(),
        };
        let expected = json_i64(module.get("exports")) as usize;
        let def_name = module
            .get("def")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{stem}.def"));
        let header_name = module
            .get("header")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{stem}.h"));
        let def_path = kit.join("def").join(&def_name);
        let hdr_path = kit.join("include").join(&header_name);
        if !def_path.exists() {
            failures.push(format!(
                "{name}: def missing: {}",
                def_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ));
            continue;
        }
        if !hdr_path.exists() {
            failures.push(format!(
                "{name}: header missing: {}",
                hdr_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ));
            continue;
        }
        let (library, defs) = parse_def(&read_text_lossy(&def_path));
        if library != path_stem(&def_path) {
            failures.push(format!(
                "{name}: def LIBRARY {library:?} != def stem {:?}",
                path_stem(&def_path)
            ));
        }
        if defs.len() != expected {
            failures.push(format!(
                "{name}: def export count {} != manifest {expected}",
                defs.len()
            ));
        }
        let ordinals: HashSet<u32> = defs.iter().map(|(_, o, _, _)| *o).collect();
        if ordinals.len() != defs.len() {
            failures.push(format!("{name}: duplicate ordinals in def"));
        }
        new_names
            .entry(name.to_lowercase())
            .or_default()
            .extend(defs.iter().map(|(n, _, _, _)| n.clone()));
        total_def += defs.len();
        let module_noname =
            defs.iter().filter(|(_, _, nn, _)| *nn).count();
        total_noname += module_noname;
        // Manifest module-row arithmetic vs the def surface
        // (cycle 321 / P157): named + ordinal-only = exports and
        // the per-module NONAME total is exports_ordinal_only.
        if let (Some(named), Some(ordonly)) = (
            module.get("exports_named").and_then(|v| v.as_i64()),
            module.get("exports_ordinal_only").and_then(|v| v.as_i64()),
        ) {
            if named + ordonly != expected as i64 {
                failures.push(format!(
                    "{name}: manifest exports_named {named} + exports_ordinal_only {ordonly} != exports {expected}"
                ));
            }
            if ordonly != module_noname as i64 {
                failures.push(format!(
                    "{name}: manifest exports_ordinal_only {ordonly} != def NONAME count {module_noname}"
                ));
            }
        }
        // Def header comment vs manifest module row: the stated
        // exports/named/ordinal-only/forwarders/size/sha256 are
        // duplicated surface, so a single-surface edit shows.
        {
            let def_text = read_text_lossy(&def_path);
            let stated = |label: &str| stated_int_after(&def_text, label);
            let comment_ok = stated("; Exports:") == Some(expected as i64)
                && stated("(named")
                    == module.get("exports_named").and_then(|v| v.as_i64())
                && stated("ordinal-only")
                    == module
                        .get("exports_ordinal_only")
                        .and_then(|v| v.as_i64())
                && stated("forwarders")
                    == module
                        .get("exports_forwarders")
                        .and_then(|v| v.as_i64());
            let size_sha_ok = match (
                def_text.find("; Size: 0x"),
                module.get("size").and_then(|v| v.as_i64()),
                module.get("sha256").and_then(|v| v.as_str()),
            ) {
                (Some(idx), Some(size), Some(sha)) => {
                    let tail = &def_text[idx + "; Size: 0x".len()..];
                    let hex: String = tail
                        .chars()
                        .take_while(|c| c.is_ascii_hexdigit())
                        .collect();
                    i64::from_str_radix(&hex, 16).ok() == Some(size)
                        && tail.contains(&format!("SHA256: {sha}"))
                }
                _ => true,
            };
            if def_text.contains("; Exports:") && !(comment_ok && size_sha_ok)
            {
                failures.push(format!(
                    "{name}: def header comment disagrees with manifest module row"
                ));
            }
        }
        let hdr_text = read_text_lossy(&hdr_path);
        let decls = header_declarations(&hdr_text);
        if decls.len() != expected {
            failures.push(format!(
                "{name}: header declares {} prototypes != manifest exports {expected}",
                decls.len()
            ));
        }
        total_hdr += decls.len();
        // Name-set agreement between def and header: a renamed
        // or swapped declaration passes count checks, so compare
        // the actual names.  Mangled def names (leading '?')
        // are declared demangled in the header, and ordinal-only
        // exports are declared as Ordinal_<n>; both are exempt
        // in the direction they cannot match.
        {
            let decl_set: HashSet<&str> = decls.iter().map(|d| d.as_str()).collect();
            let def_set: HashSet<&str> =
                defs.iter().map(|(n, _, _, _)| n.as_str()).collect();
            let missing: Vec<&str> = defs
                .iter()
                .map(|(n, _, _, _)| n.as_str())
                .filter(|n| !n.starts_with('?') && !decl_set.contains(n))
                .collect();
            if !missing.is_empty() {
                failures.push(format!(
                    "{name}: def names not declared in header: {:?}",
                    &missing[..missing.len().min(5)]
                ));
            }
            let extra: Vec<&str> = decls
                .iter()
                .map(|d| d.as_str())
                .filter(|d| !d.starts_with("Ordinal_") && !def_set.contains(d))
                .collect();
            // Demangled declarations of mangled exports are the
            // only legitimate extras; bound them by the mangled
            // def count.
            let mangled = defs.iter().filter(|(n, _, _, _)| n.starts_with('?')).count();
            if extra.len() > mangled {
                failures.push(format!(
                    "{name}: header declarations not in def: {:?}",
                    &extra[..extra.len().min(5)]
                ));
            }
            // DATA agreement: def DATA entries must match the
            // header's byte-array data declarations.
            let def_data = defs.iter().filter(|(_, _, _, d)| *d).count();
            let hdr_data = hdr_text
                .lines()
                .filter(|l| {
                    let l = l.trim();
                    l.starts_with("extern unsigned char ") && l.contains('[')
                })
                .count();
            if def_data != hdr_data {
                failures.push(format!(
                    "{name}: def DATA count {def_data} != header data declarations {hdr_data}"
                ));
            }
        }
        let sig_marks = hdr_text
            .lines()
            .filter(|line| {
                let line = line.trim();
                line.starts_with("/* INFERRED")
                    || line.starts_with("/* UNKNOWN SIGNATURE")
            })
            .count();
        if sig_marks != expected {
            failures.push(format!(
                "{name}: {sig_marks} sig-marking comments != exports {expected}"
            ));
        }
        // Separated confidence axes: one CONFIDENCE AXES line
        // per declaration.  Older kits without the lines skip
        // this check; a partial set is a failure.
        let axes_marks = hdr_text
            .lines()
            .filter(|line| {
                line.trim().starts_with("/* CONFIDENCE AXES:")
            })
            .count();
        if axes_marks != 0 && axes_marks != expected {
            failures.push(format!(
                "{name}: {axes_marks} confidence-axes comments != exports {expected}"
            ));
        }
        // INTERVAL line per declaration, same partial-set rule
        // as CONFIDENCE AXES: older kits without the lines
        // skip, a partial set is a failure.  Content is
        // cross-checked per declaration below.
        let interval_marks = hdr_text
            .lines()
            .filter(|line| line.trim().starts_with("/* INTERVAL:"))
            .count();
        if interval_marks != 0 && interval_marks != expected {
            failures.push(format!(
                "{name}: {interval_marks} interval comments != exports {expected}"
            ));
        }
        total_interval_marks += interval_marks;
        for line in hdr_text.lines() {
            let line = line.trim();
            if line.starts_with("/* STUB-VARIADIC")
                || line.starts_with("/* STUB EVIDENCE SUPERSEDED")
            {
                total_stub_tagged += 1;
            } else if line.starts_with("/* FORMAT-VARIADIC") {
                total_format_variadic += 1;
            } else if line.starts_with("/* DATA EXPORT") {
                total_data_export_notes += 1;
            } else if line.starts_with("/* DATA SIZE") {
                total_data_size_notes += 1;
            } else if line.starts_with("/* FORWARDER") {
                total_forwarder_notes += 1;
            } else if line
                .starts_with("/* OBSERVED ARG DOMAIN (compare-chain)")
            {
                total_arg_domain_cc += 1;
            } else if line
                .starts_with("/* OBSERVED ARG DOMAIN (bounds-check)")
            {
                total_arg_domain_bnd += 1;
            } else if line.starts_with("/* DATA OBSERVED:") {
                total_data_observed += 1;
            } else if line
                .starts_with("/* OBSERVED RETURN DOMAIN (negative-code)")
            {
                total_return_negcode += 1;
            } else if line
                .starts_with("/* OBSERVED ARG DIRECTION (read-only)")
            {
                total_arg_dir_read += 1;
            } else if line
                .starts_with("/* OBSERVED ARG DIRECTION (write-only)")
            {
                total_arg_dir_write += 1;
            } else if line.starts_with("/* OBSERVED ARG LOOP-COUNT:")
            {
                total_arg_loop_count += 1;
            } else if line
                .starts_with("/* OBSERVED ARG UNREAD-OVERWRITE:")
            {
                total_arg_unread_ow += 1;
            } else if line.starts_with(
                "/* OBSERVED RETURN SELECTION (constant-pair):",
            ) {
                total_return_sel_const += 1;
            }
        }
        // Residual header-surface scan (cycle 321 / P157).
        {
            let mut seen_axes_or_naming = false;
            for line in hdr_text.lines() {
                let line = line.trim();
                if let Some(form) = naming_form(line) {
                    *naming_forms.entry(form).or_insert(0) += 1;
                }
                if let Some(is_varargs) = naming_arrow(line) {
                    total_naming_arrows += 1;
                    if is_varargs {
                        total_naming_varargs_arrows += 1;
                    }
                }
                if line.starts_with("/* GHIDRA") {
                    total_ghidra_notes += 1;
                } else if line.starts_with("/* RETIRED") {
                    total_retired_notes += 1;
                }
                if line.starts_with("/* INFERRED")
                    || line.starts_with("/* UNKNOWN SIGNATURE")
                {
                    if line.contains("callsites:") {
                        total_callsite_marks += 1;
                    }
                    if line.contains("dup-normalized-from:unknown") {
                        total_dup_normalized_marks += 1;
                    }
                }
                // DATA SIZE notes, kept as a per-module multiset
                // (data names can repeat within a module).
                if let Some(rest) =
                    line.strip_prefix("/* DATA SIZE: at most ")
                {
                    if let Some(ub) = stated_int_after(rest, "") {
                        data_size_notes
                            .entry(name.clone())
                            .or_default()
                            .push(("ub".into(), ub, 0));
                    }
                } else if let Some(rest) =
                    line.strip_prefix("/* DATA SIZE: exact ")
                {
                    let exact = stated_int_after(rest, "");
                    let entries = rest
                        .find(" bytes (")
                        .and_then(|i| stated_int_after(&rest[i + 8..], ""));
                    if let (Some(exact), Some(entries)) = (exact, entries) {
                        data_size_notes
                            .entry(name.clone())
                            .or_default()
                            .push(("exact".into(), exact, entries));
                    }
                }
                // Annotation block order: generated blocks place
                // observed annotations inside header_comment,
                // before CONFIDENCE AXES / INTERVAL / NAMING.
                if annotation_mark(line).is_some() && seen_axes_or_naming {
                    annotation_order_violations += 1;
                }
                if line.starts_with("/* CONFIDENCE AXES:")
                    || line.starts_with("/* INTERVAL:")
                    || naming_form(line).is_some()
                {
                    seen_axes_or_naming = true;
                }
                if line.starts_with("extern ")
                    && !line.starts_with("extern \"")
                {
                    seen_axes_or_naming = false;
                }
            }
        }
        let naming_blocks = hdr_text.matches("/* NAMING-GENERATED").count()
            + hdr_text.matches("/* NAMING-PENDING").count();
        if naming_blocks != expected {
            failures.push(format!(
                "{name}: {naming_blocks} naming comments != exports {expected}"
            ));
        }
        for (block, decl) in naming_pairs(&hdr_text) {
            if block.contains("NAMING-PENDING") {
                continue;
            }
            for pname in decl_param_names(&decl) {
                if is_placeholder_name(&pname) {
                    continue;
                }
                if !block.contains(&format!("-> {pname} [")) {
                    failures.push(format!(
                        "{name}: renamed parameter {pname:?} in {} has no NAMING-GENERATED comment line",
                        &decl.trim()[..decl.trim().len().min(80)]
                    ));
                    break;
                }
            }
        }
        let sig = module.get("sig").cloned().unwrap_or(Json::Obj(Vec::new()));
        let sig_sum = json_i64(sig.get("inferred")) + json_i64(sig.get("unknown"));
        if sig_sum != expected as i64 {
            failures.push(format!(
                "{name}: manifest sig counts do not sum to exports"
            ));
        }
        let unknown_keys: Vec<String> = sig
            .fields()
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| k != "inferred" && k != "unknown")
            .collect();
        if !unknown_keys.is_empty() {
            let mut sorted = unknown_keys;
            sorted.sort();
            failures.push(format!(
                "{name}: manifest has unknown sig_source keys: {sorted:?}"
            ));
        }
    }
    if json_i64(counts.get("exports_total")) != total_def as i64 {
        failures.push(format!(
            "manifest exports_total {} != sum of def counts {total_def}",
            counts
                .get("exports_total")
                .map(|v| match v {
                    Json::Num(n) => n.clone(),
                    Json::Null => "None".into(),
                    other => other.to_compact(),
                })
                .unwrap_or_else(|| "None".into())
        ));
    }
    if total_hdr != total_def {
        failures.push(format!(
            "header prototype total {total_hdr} != def total {total_def}"
        ));
    }
    if let Some(want) = counts.get("modules").and_then(|v| v.as_i64()) {
        if want != modules.len() as i64 {
            failures.push(format!(
                "manifest counts.modules {want} != {} module rows",
                modules.len()
            ));
        }
    }
    // NONAME total vs counts: per-row NONAME has no manifest
    // counterpart (named NONAME and ordinal-only named rows
    // both exist), but the total is counts.exports_ordinal_only
    // by construction, and exports_named is the complement.
    if let Some(want) = counts
        .get("exports_ordinal_only")
        .and_then(|v| v.as_i64())
    {
        if want != total_noname as i64 {
            failures.push(format!(
                "manifest counts.exports_ordinal_only {want} != def NONAME total {total_noname}"
            ));
        }
        if let Some(named) = counts.get("exports_named").and_then(|v| v.as_i64())
        {
            if named != total_def as i64 - want {
                failures.push(format!(
                    "manifest counts.exports_named {named} != exports_total - exports_ordinal_only {}",
                    total_def as i64 - want
                ));
            }
        }
    }
    // Individual-annotation totals vs manifest counts.  A zero
    // total skips the check (kits predating the annotation);
    // a present-but-wrong total is a failure.
    if let Some(iv) = counts.get("interval_display") {
        if let Some(want) = iv
            .get("stub_variadic_tagged_declarations")
            .and_then(|v| v.as_i64())
        {
            if total_stub_tagged != 0 && want != total_stub_tagged as i64 {
                failures.push(format!(
                    "manifest stub_variadic_tagged_declarations {want} != STUB-VARIADIC/SUPERSEDED comments {total_stub_tagged}"
                ));
            }
        }
        if let Some(want) = iv
            .get("format_variadic_tagged_declarations")
            .and_then(|v| v.as_i64())
        {
            if total_format_variadic != 0 && want != total_format_variadic as i64
            {
                failures.push(format!(
                    "manifest format_variadic_tagged_declarations {want} != FORMAT-VARIADIC comments {total_format_variadic}"
                ));
            }
        }
    }
    if let Some(want) = counts.get("data_exports").and_then(|v| v.as_i64()) {
        if total_data_export_notes != 0
            && want != total_data_export_notes as i64
        {
            failures.push(format!(
                "manifest counts.data_exports {want} != DATA EXPORT comments {total_data_export_notes}"
            ));
        }
        if total_data_size_notes != 0 && want != total_data_size_notes as i64 {
            failures.push(format!(
                "manifest counts.data_exports {want} != DATA SIZE comments {total_data_size_notes}"
            ));
        }
    }
    // Observed-annotation totals (cycle 320 / AQ9 / P156,
    // cycle 335 / AR10 / P168, cycle 350 / AS11 / P180,
    // cycle 363 / AT10 / P190, cycle 364 / AT11 / P191,
    // cycle 365 / AT12 / P192):
    // kits carrying counts.observed_annotations must carry
    // exactly that many annotation lines; older kits without
    // the counts object (or without the later fields) skip
    // that part of the check.
    if let Some(oa) = counts.get("observed_annotations") {
        for (key, total) in [
            ("arg_domain_compare_chain_slots", total_arg_domain_cc),
            ("arg_domain_bounds_check_slots", total_arg_domain_bnd),
            ("data_observed_declarations", total_data_observed),
            (
                "return_negative_code_declarations",
                total_return_negcode,
            ),
            ("arg_direction_read_only_slots", total_arg_dir_read),
            (
                "arg_direction_write_only_slots",
                total_arg_dir_write,
            ),
            ("arg_loop_count_slots", total_arg_loop_count),
            (
                "arg_unread_overwrite_declarations",
                total_arg_unread_ow,
            ),
            (
                "return_constant_selection_declarations",
                total_return_sel_const,
            ),
        ] {
            if let Some(want) = oa.get(key).and_then(|v| v.as_i64()) {
                if want != total as i64 {
                    failures.push(format!(
                        "manifest counts.observed_annotations.{key} {want} != annotation comments {total}"
                    ));
                }
            }
        }
    }
    if let Some(want) = counts
        .get("exports_forwarders")
        .and_then(|v| v.as_i64())
    {
        if total_forwarder_notes != 0 && want != total_forwarder_notes as i64 {
            failures.push(format!(
                "manifest counts.exports_forwarders {want} != FORWARDER comments {total_forwarder_notes}"
            ));
        }
    }
    // Residual counts recomputation (cycle 321 / P157): counts
    // fields 305 left unchecked because their derivation surface
    // was overlooked.  Each relation below holds exactly on the
    // current, 195 and run-r7 kits; fields absent from counts
    // (older kits) skip, and the naming-form check additionally
    // requires every naming block to classify into a known form.
    {
        let form = |k: &str| naming_forms.get(k).copied().unwrap_or(0);
        let classified: usize = naming_forms.values().sum();
        let check = |label: &str, want: Option<i64>, got: i64,
                         failures: &mut Vec<String>| {
            if let Some(want) = want {
                if want != got {
                    failures.push(format!(
                        "manifest counts.{label} {want} != recomputed {got}"
                    ));
                }
            }
        };
        let field = |key: &str| counts.get(key).and_then(|v| v.as_i64());
        if total_hdr != 0 && classified == total_hdr && form("other") == 0 {
            check("naming_named", field("naming_named"),
                  form("evidence") as i64, &mut failures);
            check("naming_pending_v3", field("naming_pending_v3"),
                  form("pending") as i64, &mut failures);
            check("naming_unknown", field("naming_unknown"),
                  (form("none") + form("trusted") + form("split")
                   + form("dupcanon")) as i64, &mut failures);
            check("naming_unparseable", field("naming_unparseable"),
                  form("unparseable") as i64, &mut failures);
            check("naming_params_renamed",
                  field("naming_params_renamed"),
                  (total_naming_arrows - total_naming_varargs_arrows)
                      as i64,
                  &mut failures);
        }
        check("ghidra_second_opinions", field("ghidra_second_opinions"),
              total_ghidra_notes as i64, &mut failures);
        check("retired_conflicts_restored",
              field("retired_conflicts_restored"),
              total_retired_notes as i64, &mut failures);
        check("callsites_exports", field("callsites_exports"),
              total_callsite_marks as i64, &mut failures);
        check("sig_unknown_dup_normalized",
              field("sig_unknown_dup_normalized"),
              total_dup_normalized_marks as i64, &mut failures);
        if let (Some(inf), Some(unk), Some(dup)) = (
            field("sig_unknown_inference"),
            field("sig_unknown"),
            field("sig_unknown_dup_normalized"),
        ) {
            if inf != unk + dup {
                failures.push(format!(
                    "manifest counts.sig_unknown_inference {inf} != sig_unknown {unk} + sig_unknown_dup_normalized {dup}"
                ));
            }
        }
        // Duplicate-normalization counts are the rewritten-row
        // totals of the manifest normalization records.
        for (rows_key, count_key) in [
            ("dup_normalization", "dup_normalized"),
            ("named_dup_normalization", "naming_normalized"),
        ] {
            if let Some(rows) =
                manifest.get(rows_key).and_then(|v| v.as_arr())
            {
                let rewritten: i64 = rows
                    .iter()
                    .map(|r| {
                        r.get("rewritten")
                            .and_then(|v| v.as_arr())
                            .map(|a| a.len() as i64)
                            .unwrap_or(0)
                    })
                    .sum();
                check(count_key, field(count_key), rewritten,
                      &mut failures);
            }
        }
        // Context prerequisites distribution from module rows.
        if let Some(dist) = counts.get("context_prerequisites") {
            let mut recomputed: HashMap<String, i64> = HashMap::new();
            let mut have_context = true;
            for module in &modules {
                match module
                    .get("context")
                    .and_then(|c| c.get("prerequisites"))
                    .and_then(|v| v.as_str())
                {
                    Some(p) => {
                        *recomputed.entry(p.to_string()).or_insert(0) += 1
                    }
                    None => have_context = false,
                }
            }
            if have_context {
                for (key, _) in dist.fields() {
                    check(
                        &format!("context_prerequisites.{key}"),
                        dist.get(key).and_then(|v| v.as_i64()),
                        recomputed.get(key).copied().unwrap_or(0),
                        &mut failures,
                    );
                }
                let stated_sum: i64 = dist
                    .fields()
                    .iter()
                    .filter_map(|(_, v)| v.as_i64())
                    .sum();
                if stated_sum != modules.len() as i64 {
                    failures.push(format!(
                        "manifest counts.context_prerequisites sums to {stated_sum} != {} modules",
                        modules.len()
                    ));
                }
            }
        }
        if annotation_order_violations != 0 {
            failures.push(format!(
                "{annotation_order_violations} observed-annotation lines outside the generated comment-block position (before CONFIDENCE AXES)"
            ));
        }
        // Observed-annotation counts carry exactly the three
        // cycle-320 mechanism keys, those plus the cycle-335
        // negative-code key, those plus the cycle-350
        // argument-direction keys, those plus the cycle-363
        // argument loop-count key, those plus the cycle-364
        // argument unread-overwrite key, or those plus the
        // cycle-365 return constant-selection key, and a kit
        // carrying
        // them
        // explains the annotations in its README.
        if let Some(oa) = counts.get("observed_annotations") {
            let mut keys: Vec<&str> =
                oa.fields().iter().map(|(k, _)| k.as_str()).collect();
            keys.sort();
            let keys_320 = [
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "data_observed_declarations",
            ];
            let keys_335 = [
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "data_observed_declarations",
                "return_negative_code_declarations",
            ];
            let keys_350 = [
                "arg_direction_read_only_slots",
                "arg_direction_write_only_slots",
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "data_observed_declarations",
                "return_negative_code_declarations",
            ];
            let keys_363 = [
                "arg_direction_read_only_slots",
                "arg_direction_write_only_slots",
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "arg_loop_count_slots",
                "data_observed_declarations",
                "return_negative_code_declarations",
            ];
            let keys_364 = [
                "arg_direction_read_only_slots",
                "arg_direction_write_only_slots",
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "arg_loop_count_slots",
                "arg_unread_overwrite_declarations",
                "data_observed_declarations",
                "return_negative_code_declarations",
            ];
            let keys_365 = [
                "arg_direction_read_only_slots",
                "arg_direction_write_only_slots",
                "arg_domain_bounds_check_slots",
                "arg_domain_compare_chain_slots",
                "arg_loop_count_slots",
                "arg_unread_overwrite_declarations",
                "data_observed_declarations",
                "return_constant_selection_declarations",
                "return_negative_code_declarations",
            ];
            if keys != keys_320
                && keys != keys_335
                && keys != keys_350
                && keys != keys_363
                && keys != keys_364
                && keys != keys_365
            {
                failures.push(format!(
                    "manifest counts.observed_annotations keys unexpected: {keys:?}"
                ));
            }
            let readme = read_text_lossy(&kit.join("README.txt"));
            if !readme.contains("OBSERVED ARG DOMAIN")
                || !readme.contains("DATA OBSERVED")
                || ((keys == keys_335
                    || keys == keys_350
                    || keys == keys_363
                    || keys == keys_364
                    || keys == keys_365)
                    && !readme.contains("OBSERVED RETURN DOMAIN"))
                || ((keys == keys_350
                    || keys == keys_363
                    || keys == keys_364
                    || keys == keys_365)
                    && !readme.contains("OBSERVED ARG DIRECTION"))
                || ((keys == keys_363
                    || keys == keys_364
                    || keys == keys_365)
                    && !readme.contains("OBSERVED ARG LOOP-COUNT"))
                || ((keys == keys_364 || keys == keys_365)
                    && !readme
                        .contains("OBSERVED ARG UNREAD-OVERWRITE"))
                || (keys == keys_365
                    && !readme
                        .contains("OBSERVED RETURN SELECTION"))
            {
                failures.push(
                    "README.txt lacks the observed-annotation explanation the manifest counts require"
                        .into(),
                );
            }
        }
    }
    // Export-prototype summary cross-check: the manifest
    // records every export's def name, ordinal, DATA flag,
    // declared name, return/parameter types and a hash of the
    // declaration line.  Recomputing from def + header catches
    // ordinal swaps, argc/type swaps and declaration edits
    // that count and name-set checks cannot.  Older kits
    // without the summary skip this check.
    if manifest.get("schema_version").map(|v| json_i64(Some(v))) != Some(1) {
        failures.push("manifest schema_version is not 1".into());
    }
    if let Some(summary) = manifest
        .get("export_prototypes")
        .and_then(|v| v.as_arr())
    {
        if summary.len() as i64 != json_i64(counts.get("exports_total")) {
            failures.push(format!(
                "manifest export_prototypes has {} rows, exports_total is {}",
                summary.len(),
                json_i64(counts.get("exports_total"))
            ));
        }
        // Per-module def and header maps, built once.
        let mut def_maps: HashMap<String, HashMap<String, (u32, bool)>> =
            HashMap::new();
        let mut hdr_maps: HashMap<String, HashMap<String, String>> =
            HashMap::new();
        // CONFIDENCE AXES line per declared name, for the
        // header-vs-manifest axes cross-check below.
        let mut axes_maps: HashMap<
            String,
            HashMap<String, (String, String, String)>,
        > = HashMap::new();
        // Sig-marking and INTERVAL lines per declared name
        // (cycle 305 / P145): previously only their counts
        // were checked, so swapping INFERRED/UNKNOWN between
        // declarations or editing an interval passed verify.
        let mut sig_maps: HashMap<
            String,
            HashMap<String, (&'static str, Option<String>)>,
        > = HashMap::new();
        let mut interval_maps: HashMap<
            String,
            HashMap<String, IntervalMark>,
        > = HashMap::new();
        // Observed-annotation lines per declared name and def
        // export order per module (cycle 321 / P157): totals
        // alone let an annotation move to a wrong declaration
        // or def entries swap order undetected.
        let mut annotation_maps: HashMap<
            String,
            HashMap<String, Vec<(&'static str, Option<i64>)>>,
        > = HashMap::new();
        let mut def_order_maps: HashMap<String, Vec<(String, u32)>> =
            HashMap::new();
        for module in &modules {
            let name = json_str(module.get("name"));
            let def_name = json_str(module.get("def"));
            let header_name = json_str(module.get("header"));
            let (_, defs) =
                parse_def(&read_text_lossy(&kit.join("def").join(&def_name)));
            def_order_maps.insert(
                name.clone(),
                defs.iter().map(|(n, o, _, _)| (n.clone(), *o)).collect(),
            );
            def_maps.insert(
                name.clone(),
                defs.into_iter()
                    .map(|(n, o, _, d)| (n, (o, d)))
                    .collect(),
            );
            let hdr_text = read_text_lossy(
                &kit.join("include").join(&header_name),
            );
            hdr_maps.insert(name.clone(), header_decl_lines(&hdr_text));
            let mut axes_map: HashMap<
                String,
                (String, String, String),
            > = HashMap::new();
            let mut pending_axes: Option<(String, String, String)> = None;
            let mut sig_map: HashMap<
                String,
                (&'static str, Option<String>),
            > = HashMap::new();
            let mut interval_map: HashMap<String, IntervalMark> =
                HashMap::new();
            let mut pending_sig: Option<(&'static str, Option<String>)> =
                None;
            let mut pending_interval: Option<IntervalMark> = None;
            let mut annotation_map: HashMap<
                String,
                Vec<(&'static str, Option<i64>)>,
            > = HashMap::new();
            let mut pending_annotations: Vec<(&'static str, Option<i64>)> =
                Vec::new();
            for line in hdr_text.lines() {
                let line = line.trim();
                if let Some(mark) = parse_sig_mark(line) {
                    pending_sig = Some(mark);
                } else if line.starts_with("/* INTERVAL:") {
                    pending_interval = parse_interval_mark(line);
                } else if let Some(rest) =
                    line.strip_prefix("/* CONFIDENCE AXES:")
                {
                    let field = |key: &str| {
                        rest.split_whitespace()
                            .find_map(|tok| {
                                tok.strip_prefix(key)
                                    .map(|v| v.to_string())
                            })
                            .unwrap_or_default()
                    };
                    pending_axes = Some((
                        field("argc="),
                        field("type="),
                        field("proof="),
                    ));
                } else if let Some(mark) = annotation_mark(line) {
                    pending_annotations.push(mark);
                } else if line.starts_with("extern ")
                    && !line.starts_with("extern \"")
                {
                    if let Some((decl_name, _, _)) = decl_summary(line) {
                        if let Some(axes) = pending_axes.take() {
                            axes_map.insert(decl_name.clone(), axes);
                        }
                        if let Some(mark) = pending_sig.take() {
                            sig_map.insert(decl_name.clone(), mark);
                        }
                        if let Some(mark) = pending_interval.take() {
                            interval_map.insert(decl_name.clone(), mark);
                        }
                        if !pending_annotations.is_empty() {
                            annotation_map.insert(
                                decl_name,
                                std::mem::take(&mut pending_annotations),
                            );
                        }
                    } else {
                        pending_axes = None;
                        pending_sig = None;
                        pending_interval = None;
                        pending_annotations.clear();
                    }
                }
            }
            axes_maps.insert(name.clone(), axes_map);
            sig_maps.insert(name.clone(), sig_map);
            interval_maps.insert(name.clone(), interval_map);
            annotation_maps.insert(name, annotation_map);
        }
        // Def export order is the manifest summary order per
        // module (generated from the same export list); a swap
        // is harmless to linkers but breaks the canonical form
        // every kit generation carries.
        {
            let mut summary_order: HashMap<String, Vec<(String, u32)>> =
                HashMap::new();
            for row in summary {
                summary_order
                    .entry(json_str(row.get("module")))
                    .or_default()
                    .push((
                        json_str(row.get("def_name")),
                        json_i64(row.get("ordinal")) as u32,
                    ));
            }
            for (module, want) in &summary_order {
                if let Some(got) = def_order_maps.get(module) {
                    if got != want {
                        failures.push(format!(
                            "{module}: def export order differs from manifest summary order"
                        ));
                    }
                }
            }
        }
        let mut mismatches: Vec<String> = Vec::new();
        for row in summary {
            let module = json_str(row.get("module"));
            let def_name = json_str(row.get("def_name"));
            let decl_name = json_str(row.get("decl_name"));
            let ordinal = json_i64(row.get("ordinal"));
            let data = row.get("data").map(|v| v.truthy()).unwrap_or(false);
            match def_maps
                .get(&module)
                .and_then(|m| m.get(&def_name))
            {
                Some((o, d)) if *o as i64 == ordinal && *d == data => {}
                Some((o, d)) => mismatches.push(format!(
                    "{module}:{def_name} def ordinal/DATA {o}/{d} != summary {ordinal}/{data}"
                )),
                None => mismatches.push(format!(
                    "{module}:{def_name} in summary but not in def"
                )),
            }
            match hdr_maps
                .get(&module)
                .and_then(|m| m.get(&decl_name))
            {
                Some(line) => {
                    if sha256_hex(line.trim().as_bytes())
                        != json_str(row.get("decl_sha256"))
                    {
                        mismatches.push(format!(
                            "{module}:{decl_name} declaration differs from summary: {line}"
                        ));
                    } else if let Some((_, ret, types)) = decl_summary(line) {
                        let want_types: Vec<String> = row
                            .get("param_types")
                            .and_then(|v| v.as_arr())
                            .map(|a| {
                                a.iter()
                                    .map(|t| {
                                        t.as_str().unwrap_or("").to_string()
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        if ret != json_str(row.get("return_type"))
                            || types != want_types
                        {
                            mismatches.push(format!(
                                "{module}:{decl_name} return/param types differ from summary"
                            ));
                        }
                    }
                }
                None => mismatches.push(format!(
                    "{module}:{decl_name} in summary but not declared in header"
                )),
            }
            // Header CONFIDENCE AXES line vs manifest axes.
            // Kits predating the axes have neither side and skip.
            if let Some(axes) = row.get("confidence_axes") {
                if let Some(want_argc) = axes.get("argc_confidence") {
                    // Header proof display splits semi-circular
                    // by original-evidence class count (cycle
                    // 35); older kits carry the plain state.
                    let proof_display = match json_str(
                        axes.get("proof_substate"),
                    )
                    .as_str()
                    {
                        "semi-circular-single-original-evidence" => {
                            "semi-circular(single-original-evidence)"
                                .to_string()
                        }
                        "semi-circular-multiple-original-evidence" => {
                            "semi-circular(multiple-original-evidence)"
                                .to_string()
                        }
                        _ => json_str(axes.get("proof_state")),
                    };
                    // Cycle 56: semi-circular rows with a
                    // caller class append the per-tag matched
                    // call-site scale.  Kits predating the
                    // field carry no suffix and still verify.
                    let proof_display = {
                        let suffix = match json_str(
                            axes.get("caller_site_support"),
                        )
                        .as_str()
                        {
                            "caller-multiple-matched-sites" => {
                                ",caller-matched-sites>=2"
                            }
                            "caller-1-matched-site" => {
                                ",caller-matched-sites=1"
                            }
                            "caller-0-matched-sites" => {
                                ",caller-matched-sites=0"
                            }
                            _ => "",
                        };
                        if suffix.is_empty()
                            || !proof_display.starts_with("semi-circular(")
                        {
                            proof_display
                        } else {
                            match proof_display.strip_suffix(')') {
                                Some(head) => {
                                    format!("{head}{suffix})")
                                }
                                None => proof_display,
                            }
                        }
                    };
                    let want = (
                        json_str(Some(want_argc)),
                        json_str(axes.get("type_confidence")),
                        proof_display,
                    );
                    match axes_maps
                        .get(&module)
                        .and_then(|m| m.get(&decl_name))
                    {
                        Some(got) if *got == want => {}
                        Some(got) => mismatches.push(format!(
                            "{module}:{decl_name} header confidence axes {got:?} != manifest {want:?}"
                        )),
                        None => mismatches.push(format!(
                            "{module}:{decl_name} manifest has confidence axes but header line is missing"
                        )),
                    }
                }
            }
            // Header sig-mark vs manifest sig_source/tier
            // (cycle 305 / P145).  Count checks alone let an
            // INFERRED/UNKNOWN swap or a tier edit pass.
            {
                let want_kind = json_str(row.get("sig_source"));
                if want_kind == "inferred" || want_kind == "unknown" {
                    match sig_maps.get(&module).and_then(|m| m.get(&decl_name))
                    {
                        Some((kind, tier)) => {
                            if *kind != want_kind {
                                mismatches.push(format!(
                                    "{module}:{decl_name} header sig-mark {kind} != manifest sig_source {want_kind}"
                                ));
                            } else if let Some(tier) = tier {
                                let want_tier =
                                    json_str(row.get("sig_confidence"));
                                if *tier != want_tier {
                                    mismatches.push(format!(
                                        "{module}:{decl_name} header sig-mark tier {tier} != manifest sig_confidence {want_tier}"
                                    ));
                                }
                            }
                        }
                        None => mismatches.push(format!(
                            "{module}:{decl_name} header sig-marking comment is missing"
                        )),
                    }
                }
            }
            // Header INTERVAL head vs manifest argc_interval
            // (cycle 305 / P145).  Kits without INTERVAL lines
            // skip; a kit with them must match per declaration.
            if total_interval_marks != 0 {
                if let Some(iv) = row
                    .get("confidence_axes")
                    .and_then(|a| a.get("argc_interval"))
                {
                    match interval_maps
                        .get(&module)
                        .and_then(|m| m.get(&decl_name))
                    {
                        Some(mark) => {
                            let axes = row.get("confidence_axes");
                            let want_upper =
                                match json_str(iv.get("upper_bound_basis"))
                                    .as_str()
                                {
                                    "" => "unproven".to_string(),
                                    other => other.to_string(),
                                };
                            let ok = if data {
                                mark.data
                            } else {
                                !mark.data
                                    && mark.lower
                                        == json_i64(
                                            iv.get("lower_bound_body_use"),
                                        )
                                    && mark.declared
                                        == json_i64(
                                            iv.get("declared_dword_argc"),
                                        )
                                    && mark.width
                                        == json_i64(iv.get(
                                            "width_declared_minus_lower",
                                        ))
                                    && mark.upper == want_upper
                                    && mark.variadic
                                        == axes
                                            .and_then(|a| a.get("variadic"))
                                            .map(|v| v.truthy())
                                            .unwrap_or(false)
                                    && mark.powerless
                                        == iv
                                            .get("powerless")
                                            .map(|v| v.truthy())
                                            .unwrap_or(false)
                            };
                            if !ok {
                                mismatches.push(format!(
                                    "{module}:{decl_name} header INTERVAL {mark:?} != manifest argc_interval"
                                ));
                            }
                        }
                        None => mismatches.push(format!(
                            "{module}:{decl_name} header INTERVAL comment is missing"
                        )),
                    }
                }
            }
            // Observed-annotation placement (cycle 321 / P157,
            // cycle 335 / P168, cycle 350 / P180, cycle 363 /
            // P190, cycle 364 / P191, cycle 365 / P192): an
            // arg-domain or
            // loop-count note must sit on a function whose
            // declared parameter at the stated position is
            // DWORD (the 320 / 344 candidate condition), a data
            // note on a data declaration, a negative-code note
            // on a DWORD-return function (the 313/335 candidate
            // condition), an argument-direction note on a
            // function whose declared parameter at the stated
            // position is LPVOID/opaque (the 332/350 candidate
            // condition), an unread-overwrite note on a
            // non-variadic function whose stated position is
            // the last declared argument at position <=3 (the
            // 340 candidate condition), a constant-selection
            // note on a DWORD-return function (the 348
            // candidate condition).
            // The observed values themselves are image-derived
            // and not rechecked here.
            if let Some(marks) = annotation_maps
                .get(&module)
                .and_then(|m| m.get(&decl_name))
            {
                for (kind, argpos) in marks {
                    let ok = if *kind == "data" {
                        data
                    } else if *kind == "negcode"
                        || *kind == "sel-const"
                    {
                        !data
                            && json_str(row.get("return_type"))
                                == "DWORD"
                    } else if data {
                        false
                    } else {
                        let types: Vec<String> = row
                            .get("param_types")
                            .and_then(|v| v.as_arr())
                            .map(|a| {
                                a.iter()
                                    .map(|t| {
                                        t.as_str().unwrap_or("").to_string()
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        match argpos {
                            Some(pos) if *pos >= 0 => {
                                if *kind == "unread-ow" {
                                    *pos <= 3
                                        && *pos as usize + 1
                                            == types.len()
                                        && !types
                                            .iter()
                                            .any(|t| t == "...")
                                } else {
                                    types
                                        .get(*pos as usize)
                                        .map(|t| {
                                            if *kind == "dir-read"
                                                || *kind == "dir-write"
                                            {
                                                t == "LPVOID"
                                                    || t.starts_with(
                                                        "WINCE_KIT_OPAQUE",
                                                    )
                                            } else {
                                                t == "DWORD"
                                            }
                                        })
                                        .unwrap_or(false)
                                }
                            }
                            _ => false,
                        }
                    };
                    if !ok {
                        mismatches.push(format!(
                            "{module}:{decl_name} observed annotation {kind} arg{argpos:?} does not fit the declaration"
                        ));
                    }
                }
            }
            // INTERVAL type-class sets vs manifest type_class_sets
            // rendering (cycle 321 / P157).
            if total_interval_marks != 0 && !data {
                if let (Some(mark), Some(sets)) = (
                    interval_maps.get(&module).and_then(|m| m.get(&decl_name)),
                    row.get("confidence_axes")
                        .and_then(|a| a.get("type_class_sets"))
                        .and_then(|v| v.as_arr()),
                ) {
                    if !mark.type_classes.is_empty() {
                        let rendered: Vec<String> = sets
                            .iter()
                            .map(|set| {
                                let slot = json_str(set.get("slot"));
                                let label = if slot == "return" {
                                    "ret".to_string()
                                } else {
                                    slot
                                };
                                let classes: Vec<String> = set
                                    .get("classes")
                                    .and_then(|v| v.as_arr())
                                    .map(|a| {
                                        a.iter()
                                            .map(|c| {
                                                c.as_str()
                                                    .unwrap_or("")
                                                    .to_string()
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                if set
                                    .get("powerless")
                                    .map(|v| v.truthy())
                                    .unwrap_or(false)
                                {
                                    format!(
                                        "{label}={{{}:powerless}}",
                                        classes.join("|")
                                    )
                                } else {
                                    format!(
                                        "{label}={{{}}}",
                                        classes.join("|")
                                    )
                                }
                            })
                            .collect();
                        if mark.type_classes != rendered.join(" ") {
                            mismatches.push(format!(
                                "{module}:{decl_name} header INTERVAL type-classes differ from manifest type_class_sets"
                            ));
                        }
                    }
                }
            }
            if mismatches.len() >= 5 {
                break;
            }
        }
        if !mismatches.is_empty() {
            failures.push(format!(
                "export prototype summary mismatch: {mismatches:?}"
            ));
        }
    }
    // Manifest internal consistency: summary rows are unique
    // per (module, ordinal) and (module, def_name), data
    // rows match the summary's DATA rows exactly, observed
    // constants reference real exports, and the forwarder
    // list matches its count.  Count-only checks let a
    // duplicated row hide a deleted one.
    if let Some(summary) = manifest
        .get("export_prototypes")
        .and_then(|v| v.as_arr())
    {
        let mut seen_ord: HashSet<(String, i64)> = HashSet::new();
        let mut seen_def: HashSet<(String, String)> = HashSet::new();
        let mut data_keys: HashSet<(String, i64)> = HashSet::new();
        let mut export_keys: HashSet<(String, i64)> = HashSet::new();
        let mut export_names: HashSet<(String, String)> = HashSet::new();
        for row in summary {
            export_names.insert((
                json_str(row.get("module")).to_lowercase(),
                json_str(row.get("def_name")),
            ));
            export_names.insert((
                json_str(row.get("module")).to_lowercase(),
                json_str(row.get("decl_name")),
            ));
            let module = json_str(row.get("module"));
            let ordinal = json_i64(row.get("ordinal"));
            if !seen_ord.insert((module.clone(), ordinal)) {
                failures.push(format!(
                    "manifest export_prototypes duplicates {module} ordinal {ordinal}"
                ));
                break;
            }
            if !seen_def.insert((module.clone(), json_str(row.get("def_name")))) {
                failures.push(format!(
                    "manifest export_prototypes duplicates {module} def name {}",
                    json_str(row.get("def_name"))
                ));
                break;
            }
            let conf = json_str(row.get("sig_confidence"));
            if !matches!(conf.as_str(), "high" | "medium" | "low" | "none") {
                failures.push(format!(
                    "manifest export_prototypes {module} ordinal {ordinal} has bad sig_confidence {conf}"
                ));
                break;
            }
            if let Some(axes) = row.get("confidence_axes") {
                let typed = json_i64(axes.get("typed_args"));
                let placeholder = json_i64(axes.get("placeholder_args"));
                let nparams = row
                    .get("param_types")
                    .and_then(|v| v.as_arr())
                    .map(|a| a.len() as i64)
                    .unwrap_or(0);
                if typed < 0 || placeholder < 0 || typed + placeholder > nparams {
                    failures.push(format!(
                        "manifest export_prototypes {module} ordinal {ordinal} confidence_axes inconsistent with param_types"
                    ));
                    break;
                }
                // Separated axes (newer kits): tier values,
                // slot arithmetic, and the proof claim must be
                // internally consistent.  This checks display
                // consistency, not signature truth.
                if axes.get("argc_confidence").is_some() {
                    let argc_tier =
                        json_str(axes.get("argc_confidence"));
                    let type_tier =
                        json_str(axes.get("type_confidence"));
                    let proof = json_str(axes.get("proof_state"));
                    // Proof substate (cycle 35): when present it
                    // must agree with proof_state and the
                    // original-evidence class count.
                    let substate =
                        json_str(axes.get("proof_substate"));
                    let class_count = axes
                        .get("original_evidence_classes")
                        .and_then(|v| v.as_arr())
                        .map(|a| a.len() as i64);
                    let substate_bad = !substate.is_empty()
                        && match substate.as_str() {
                            "semi-circular-single-original-evidence" => {
                                proof != "semi-circular"
                                    || class_count
                                        .map(|c| c > 1)
                                        .unwrap_or(true)
                            }
                            "semi-circular-multiple-original-evidence" => {
                                proof != "semi-circular"
                                    || class_count
                                        .map(|c| c < 2)
                                        .unwrap_or(true)
                            }
                            other => other != proof,
                        };
                    let independent = axes
                        .get("independent_proof")
                        .map(|v| v.truthy())
                        .unwrap_or(false);
                    let specific = json_i64(axes.get("specific_slots"));
                    let generic = json_i64(axes.get("generic_slots"));
                    let witnessed =
                        json_i64(axes.get("witnessed_specific_slots"));
                    let data = row
                        .get("data")
                        .map(|v| v.truthy())
                        .unwrap_or(false);
                    let slots = if data {
                        0
                    } else {
                        1 + row
                            .get("param_types")
                            .and_then(|v| v.as_arr())
                            .map(|a| {
                                a.iter()
                                    .filter(|t| {
                                        t.as_str() != Some("...")
                                    })
                                    .count() as i64
                            })
                            .unwrap_or(0)
                    };
                    let bad = !matches!(
                        argc_tier.as_str(),
                        "high" | "medium" | "low" | "none" | "n/a"
                    ) || !matches!(
                        type_tier.as_str(),
                        "high" | "medium" | "low" | "none" | "n/a"
                    ) || !matches!(
                        proof.as_str(),
                        "independent"
                            | "semi-circular"
                            | "unproven"
                            | "contradiction"
                            | "n/a"
                    ) || substate_bad
                        || independent != (proof == "independent")
                        || specific < 0
                        || generic < 0
                        || witnessed < 0
                        || witnessed > specific
                        || specific + generic != slots
                        || (data
                            && (argc_tier != "n/a"
                                || type_tier != "n/a"
                                || proof != "n/a"));
                    if bad {
                        failures.push(format!(
                            "manifest export_prototypes {module} ordinal {ordinal} separated confidence axes inconsistent: argc={argc_tier} type={type_tier} proof={proof} specific={specific} generic={generic} witnessed={witnessed} slots={slots}"
                        ));
                        break;
                    }
                    // Interval display (newer kits): arithmetic
                    // and slot-set shape must be internally
                    // consistent; a proven upper bound may only
                    // be claimed on the psl-info-exact basis.
                    if let Some(iv) = axes.get("argc_interval") {
                        let lower = iv
                            .get("lower_bound_body_use")
                            .and_then(|v| v.as_i64());
                        let declared = iv
                            .get("declared_dword_argc")
                            .and_then(|v| v.as_i64());
                        let width = iv
                            .get("width_declared_minus_lower")
                            .and_then(|v| v.as_i64());
                        let basis =
                            json_str(iv.get("upper_bound_basis"));
                        let upper_proven = iv
                            .get("upper_bound_proven")
                            .map(|v| v.truthy())
                            .unwrap_or(false);
                        let sets_len = axes
                            .get("type_class_sets")
                            .and_then(|v| v.as_arr())
                            .map(|a| a.len() as i64);
                        let bad_iv = if data {
                            lower.is_some()
                                || declared.is_some()
                                || sets_len != Some(0)
                        } else {
                            match (lower, declared, width) {
                                (Some(l), Some(d), Some(w)) => {
                                    l < 0
                                        || d < 0
                                        || w != d - l
                                        || sets_len != Some(slots)
                                }
                                _ => true,
                            }
                        } || upper_proven != (basis == "psl-info-exact")
                            || (!basis.is_empty()
                                && !matches!(
                                    basis.as_str(),
                                    "psl-info-exact"
                                        | "stream-contract-adopted"
                                ));
                        if bad_iv {
                            failures.push(format!(
                                "manifest export_prototypes {module} ordinal {ordinal} argc_interval/type_class_sets inconsistent: lower={lower:?} declared={declared:?} width={width:?} basis={basis} upper_proven={upper_proven} sets={sets_len:?} slots={slots}"
                            ));
                            break;
                        }
                    }
                }
            }
            export_keys.insert((module.clone(), ordinal));
            if row.get("data").map(|v| v.truthy()).unwrap_or(false) {
                data_keys.insert((module, ordinal));
            }
        }
        if let Some(rows) = manifest.get("data_exports").and_then(|v| v.as_arr()) {
            let row_keys: HashSet<(String, i64)> = rows
                .iter()
                .map(|r| (json_str(r.get("module")), json_i64(r.get("ordinal"))))
                .collect();
            if row_keys.len() != rows.len() || row_keys != data_keys {
                failures.push(
                    "manifest data_exports rows do not match summary DATA rows"
                        .into(),
                );
            }
        }
        if let Some(rows) = manifest
            .get("observed_constants")
            .and_then(|v| v.as_arr())
        {
            let mut seen_rows: HashSet<String> = HashSet::new();
            for row in rows {
                if !seen_rows.insert(row.to_compact()) {
                    failures.push(
                        "manifest observed_constants has duplicate rows".into(),
                    );
                    break;
                }
                let key = (json_str(row.get("module")), json_i64(row.get("ordinal")));
                if !export_keys.contains(&key) {
                    failures.push(format!(
                        "manifest observed_constants references unknown export {} ordinal {}",
                        key.0, key.1
                    ));
                    break;
                }
                if row.get("observed_only").map(|v| v.truthy()) != Some(true) {
                    failures.push(
                        "manifest observed_constants row lacks observed_only"
                            .into(),
                    );
                    break;
                }
            }
        }
        if let Some(rows) = manifest.get("forwarders").and_then(|v| v.as_arr()) {
            if rows.len() as i64 != json_i64(counts.get("exports_forwarders")) {
                failures.push(format!(
                    "manifest forwarders has {} rows, counts.exports_forwarders is {}",
                    rows.len(),
                    json_i64(counts.get("exports_forwarders"))
                ));
            }
            // Forwarder row name and per-module forwarder counts
            // vs the summary / module rows (cycle 321 / P157).
            {
                let mut summary_names: HashMap<(String, i64), String> =
                    HashMap::new();
                for row in summary {
                    summary_names.insert(
                        (
                            json_str(row.get("module")),
                            json_i64(row.get("ordinal")),
                        ),
                        json_str(row.get("def_name")),
                    );
                }
                for row in rows {
                    let key = (
                        json_str(row.get("module")),
                        json_i64(row.get("ordinal")),
                    );
                    if summary_names.get(&key)
                        != Some(&json_str(row.get("name")))
                    {
                        failures.push(format!(
                            "manifest forwarder {}:{} name disagrees with summary def_name",
                            key.0, key.1
                        ));
                        break;
                    }
                }
                let mut fwd_by_module: HashMap<String, i64> =
                    HashMap::new();
                for row in rows {
                    *fwd_by_module
                        .entry(json_str(row.get("module")))
                        .or_insert(0) += 1;
                }
                for module in &modules {
                    let name = json_str(module.get("name"));
                    if let Some(want) = module
                        .get("exports_forwarders")
                        .and_then(|v| v.as_i64())
                    {
                        let got =
                            fwd_by_module.get(&name).copied().unwrap_or(0);
                        if want != got {
                            failures.push(format!(
                                "{name}: manifest exports_forwarders {want} != forwarder rows {got}"
                            ));
                        }
                    }
                }
            }
            for row in rows {
                let key = (json_str(row.get("module")), json_i64(row.get("ordinal")));
                if !export_keys.contains(&key) {
                    failures.push(format!(
                        "manifest forwarders references unknown export {} ordinal {}",
                        key.0, key.1
                    ));
                    break;
                }
                // Structured target must resolve inside the kit
                // when it names a kit module.
                let tmod = json_str(row.get("target_module"));
                let tmod_file = format!("{}.dll", tmod.to_lowercase());
                let in_kit = export_keys.iter().any(|(m, _)| *m == tmod_file);
                if in_kit {
                    let tord = row.get("target_ordinal").map(|v| json_i64(Some(v)));
                    let tname = json_str(row.get("target_name"));
                    let resolved = match tord {
                        Some(o) if o > 0 => {
                            export_keys.contains(&(tmod_file.clone(), o))
                        }
                        _ => export_names
                            .contains(&(tmod_file.clone(), tname.clone())),
                    };
                    if !resolved {
                        failures.push(format!(
                            "manifest forwarder {}:{} target {} does not resolve",
                            key.0,
                            key.1,
                            json_str(row.get("target"))
                        ));
                        break;
                    }
                }
                // The flat target string must agree with the
                // structured fields (cycle 305 / P145): it is
                // what header FORWARDER notes and readers show.
                let tname = json_str(row.get("target_name"));
                let tord = json_i64(row.get("target_ordinal"));
                let want_target = if !tname.is_empty() {
                    format!("{tmod}.{tname}")
                } else if tord > 0 {
                    format!("{tmod}.#{tord}")
                } else {
                    String::new()
                };
                if !want_target.is_empty()
                    && json_str(row.get("target")) != want_target
                {
                    failures.push(format!(
                        "manifest forwarder {}:{} target string disagrees with structured target",
                        key.0, key.1
                    ));
                    break;
                }
            }
        }
    }
    // Counts recomputation (cycle 305 / P145): distribution
    // counts that are derivable from the export_prototypes
    // rows must agree with them.  Previously only
    // exports_total/forwarders/data/registry/provenance were
    // checked, so editing sig_unknown or a confidence
    // distribution passed verify.  Fields not derivable from
    // the kit surface (naming_*, opaque, callsites, dup,
    // sig_usable, context) are not checked here.  Only fields
    // present in counts are compared, so older kits skip the
    // distributions they do not carry.
    if let Some(summary) = manifest
        .get("export_prototypes")
        .and_then(|v| v.as_arr())
    {
        let mut check_count = |label: &str, want: Option<i64>, got: i64| {
            if let Some(want) = want {
                if want != got {
                    failures.push(format!(
                        "manifest counts.{label} {want} != recomputed {got}"
                    ));
                }
            }
        };
        let field = |obj: &Json, key: &str| {
            obj.get(key).and_then(|v| v.as_i64())
        };
        let n_source = |src: &str| {
            summary
                .iter()
                .filter(|r| json_str(r.get("sig_source")) == src)
                .count() as i64
        };
        check_count("sig_inferred", field(&counts, "sig_inferred"), n_source("inferred"));
        // Opaque positions (cycle 321 / P157): generate counts
        // WINCE_KIT_OPAQUE_MIN occurrences in the named
        // declarations, which the summary param/return types
        // reproduce exactly.
        check_count(
            "opaque_arg_positions",
            field(&counts, "opaque_arg_positions"),
            summary
                .iter()
                .map(|r| {
                    let params = r
                        .get("param_types")
                        .and_then(|v| v.as_arr())
                        .map(|a| {
                            a.iter()
                                .filter(|t| {
                                    t.as_str()
                                        .map(|t| {
                                            t.starts_with(
                                                "WINCE_KIT_OPAQUE_MIN",
                                            )
                                        })
                                        .unwrap_or(false)
                                })
                                .count() as i64
                        })
                        .unwrap_or(0);
                    let ret = if json_str(r.get("return_type"))
                        .starts_with("WINCE_KIT_OPAQUE_MIN")
                    {
                        1
                    } else {
                        0
                    };
                    params + ret
                })
                .sum(),
        );
        check_count("sig_unknown", field(&counts, "sig_unknown"), n_source("unknown"));
        if let Some(dist) = counts.get("sig_confidence") {
            for (tier, _) in dist.fields() {
                let got = summary
                    .iter()
                    .filter(|r| json_str(r.get("sig_confidence")) == *tier)
                    .count() as i64;
                check_count(
                    &format!("sig_confidence.{tier}"),
                    field(dist, tier),
                    got,
                );
            }
        }
        if let Some(axes_counts) = counts.get("confidence_axes") {
            for (group, row_key) in [
                ("argc", "argc_confidence"),
                ("type", "type_confidence"),
                ("proof", "proof_state"),
                ("proof_substate", "proof_substate"),
                ("caller_site_support", "caller_site_support"),
            ] {
                if let Some(dist) = axes_counts.get(group) {
                    for (tier, _) in dist.fields() {
                        let got = summary
                            .iter()
                            .filter(|r| {
                                r.get("confidence_axes")
                                    .map(|a| json_str(a.get(row_key)))
                                    .as_deref()
                                    == Some(tier.as_str())
                            })
                            .count() as i64;
                        check_count(
                            &format!("confidence_axes.{group}.{tier}"),
                            field(dist, tier),
                            got,
                        );
                    }
                }
            }
        }
        if let Some(iv) = counts.get("interval_display") {
            let axes_of = |r: &Json| r.get("confidence_axes").cloned();
            let iv_of = |r: &Json| {
                r.get("confidence_axes")
                    .and_then(|a| a.get("argc_interval"))
                    .cloned()
            };
            let width_of = |r: &Json| {
                iv_of(r).and_then(|iv| {
                    iv.get("width_declared_minus_lower")
                        .and_then(|v| v.as_i64())
                })
            };
            let n_width = |pred: &dyn Fn(i64) -> bool| {
                summary
                    .iter()
                    .filter(|r| width_of(r).map(|w| pred(w)).unwrap_or(false))
                    .count() as i64
            };
            check_count(
                "interval_display.function_declarations",
                field(iv, "function_declarations"),
                summary
                    .iter()
                    .filter(|r| {
                        !r.get("data").map(|v| v.truthy()).unwrap_or(false)
                    })
                    .count() as i64,
            );
            check_count(
                "interval_display.lower_eq_declared",
                field(iv, "lower_eq_declared"),
                n_width(&|w| w == 0),
            );
            check_count(
                "interval_display.lower_lt_declared",
                field(iv, "lower_lt_declared"),
                n_width(&|w| w > 0),
            );
            check_count(
                "interval_display.lower_gt_declared",
                field(iv, "lower_gt_declared"),
                n_width(&|w| w < 0),
            );
            if let Some(hist) =
                iv.get("width_declared_dword_minus_bodyuse_lower")
            {
                for (w, _) in hist.fields() {
                    if let Ok(want_w) = w.parse::<i64>() {
                        check_count(
                            &format!(
                                "interval_display.width_declared_dword_minus_bodyuse_lower.{w}"
                            ),
                            field(hist, w),
                            n_width(&|x| x == want_w),
                        );
                    }
                }
            }
            let n_basis = |basis: &str| {
                summary
                    .iter()
                    .filter(|r| {
                        iv_of(r)
                            .map(|iv| json_str(iv.get("upper_bound_basis")))
                            .as_deref()
                            == Some(basis)
                    })
                    .count() as i64
            };
            check_count(
                "interval_display.upper_bound_psl_info_exact",
                field(iv, "upper_bound_psl_info_exact"),
                n_basis("psl-info-exact"),
            );
            check_count(
                "interval_display.upper_bound_stream_contract_adopted",
                field(iv, "upper_bound_stream_contract_adopted"),
                n_basis("stream-contract-adopted"),
            );
            check_count(
                "interval_display.variadic_declarations",
                field(iv, "variadic_declarations"),
                summary
                    .iter()
                    .filter(|r| {
                        axes_of(r)
                            .and_then(|a| {
                                a.get("variadic").map(|v| v.truthy())
                            })
                            .unwrap_or(false)
                    })
                    .count() as i64,
            );
            check_count(
                "interval_display.unknown_placeholder_declarations",
                field(iv, "unknown_placeholder_declarations"),
                summary
                    .iter()
                    .filter(|r| {
                        iv_of(r)
                            .and_then(|iv| {
                                iv.get("powerless").map(|v| v.truthy())
                            })
                            .unwrap_or(false)
                    })
                    .count() as i64,
            );
            let slot_sum = |key: &str| {
                summary
                    .iter()
                    .map(|r| {
                        axes_of(r)
                            .map(|a| json_i64(a.get(key)))
                            .unwrap_or(0)
                    })
                    .sum::<i64>()
            };
            check_count(
                "interval_display.generic_slots",
                field(iv, "generic_slots"),
                slot_sum("generic_slots"),
            );
            check_count(
                "interval_display.specific_slots",
                field(iv, "specific_slots"),
                slot_sum("specific_slots"),
            );
            let powerless_slots = |r: &Json| {
                axes_of(r)
                    .and_then(|a| {
                        a.get("type_class_sets")
                            .and_then(|v| v.as_arr())
                            .map(|sets| {
                                sets.iter()
                                    .filter(|s| {
                                        s.get("powerless")
                                            .map(|v| v.truthy())
                                            .unwrap_or(false)
                                    })
                                    .count() as i64
                            })
                    })
                    .unwrap_or(0)
            };
            check_count(
                "interval_display.powerless_slots",
                field(iv, "powerless_slots"),
                summary.iter().map(powerless_slots).sum(),
            );
            check_count(
                "interval_display.declarations_with_powerless_slot",
                field(iv, "declarations_with_powerless_slot"),
                summary
                    .iter()
                    .filter(|r| powerless_slots(r) > 0)
                    .count() as i64,
            );
        }
    }
    // Data-export size records: manifest data_exports must
    // agree with the DATA count and carry a size bound (or an
    // exact vtable size) per row.
    if let Some(rows) = manifest.get("data_exports").and_then(|v| v.as_arr()) {
        if rows.len() as i64 != json_i64(counts.get("data_exports")) {
            failures.push(format!(
                "manifest data_exports has {} rows, counts.data_exports is {}",
                rows.len(),
                json_i64(counts.get("data_exports"))
            ));
        }
        for row in rows {
            let ub = json_i64(row.get("size_ub"));
            let exact = json_i64(row.get("size_exact"));
            if ub <= 0 && exact <= 0 {
                failures.push(format!(
                    "data export {}:{} has no size bound or exact size",
                    json_str(row.get("module")),
                    json_str(row.get("name"))
                ));
                break;
            }
            if exact > 0 && ub > 0 && exact > ub {
                failures.push(format!(
                    "data export {}:{} exact size {exact} exceeds upper bound {ub}",
                    json_str(row.get("module")),
                    json_str(row.get("name"))
                ));
                break;
            }
        }
    }
    // DATA SIZE notes vs data_exports rows as a per-module
    // multiset (cycle 321 / P157): exact notes carry the vtable
    // entry count, upper-bound notes the size_ub.  Kits whose
    // headers carry no DATA SIZE notes skip (older surface).
    if let Some(rows) = manifest.get("data_exports").and_then(|v| v.as_arr())
    {
        let total_notes: usize =
            data_size_notes.values().map(|v| v.len()).sum();
        if total_notes != 0 {
            let mut want_by_module: HashMap<
                String,
                Vec<(String, i64, i64)>,
            > = HashMap::new();
            for row in rows {
                let exact = json_i64(row.get("size_exact"));
                let entries = json_i64(row.get("vtable_entries"));
                let key = if exact > 0 && entries > 0 {
                    ("exact".to_string(), exact, entries)
                } else {
                    ("ub".to_string(), json_i64(row.get("size_ub")), 0)
                };
                want_by_module
                    .entry(json_str(row.get("module")))
                    .or_default()
                    .push(key);
            }
            for (module, want) in &mut want_by_module {
                let mut got = data_size_notes
                    .get(module)
                    .cloned()
                    .unwrap_or_default();
                want.sort();
                got.sort();
                if *want != got {
                    failures.push(format!(
                        "{module}: DATA SIZE notes disagree with manifest data_exports size records"
                    ));
                }
            }
        }
    }
    // Type-vocabulary check: every type token used in a module
    // header declaration must be defined by wince_types.h (or
    // be a builtin).  Inference can introduce a new type name
    // (HANDLE, FARPROC, LONG, ...) faster than the basic-type
    // table; without this check the kit only fails when a user
    // compiles it.
    {
        let types_text = read_text_lossy(&kit.join("include").join("wince_types.h"));
        let mut defined: HashSet<String> = HashSet::new();
        for line in types_text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("typedef ") {
                let rest = rest.trim_end_matches(';');
                // Last identifier on the line is the new name
                // (function-pointer typedefs: `typedef int
                // (*FARPROC)(void)`).
                let idents: Vec<&str> = rest
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .filter(|t| !t.is_empty())
                    .collect();
                if line.contains("(*") {
                    if let Some(i) = idents.iter().position(|t| *t == "void") {
                        if i > 0 {
                            defined.insert(idents[i - 1].to_string());
                        }
                    }
                } else if let Some(last) = idents.last() {
                    defined.insert(last.to_string());
                }
            }
            if let Some(rest) = line.strip_prefix("struct ") {
                if let Some(name) = rest.split_whitespace().next() {
                    defined.insert(name.trim_end_matches('{').to_string());
                }
            }
        }
        for b in ["void", "char", "short", "int", "long", "unsigned", "const", "..."] {
            defined.insert(b.to_string());
        }
        let mut unknown_types: HashSet<String> = HashSet::new();
        for module in &modules {
            let name = json_str(module.get("name"));
            let stem = match name.rsplit_once('.') {
                Some((stem, _)) => stem.to_string(),
                None => name.clone(),
            };
            let header_name = module
                .get("header")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{stem}.h"));
            let hdr_text =
                read_text_lossy(&kit.join("include").join(&header_name));
            for line in hdr_text.lines() {
                let line = line.trim();
                let Some(rest) = line.strip_prefix("extern ") else {
                    continue;
                };
                if rest.starts_with('"') {
                    continue;
                }
                // Return type: first token.  Parameter types:
                // first token of each comma-separated parameter.
                let mut tokens: Vec<&str> = Vec::new();
                if let Some(first) = rest.split_whitespace().next() {
                    tokens.push(first);
                }
                if let (Some(l), Some(r)) = (rest.find('('), rest.rfind(')')) {
                    if l < r {
                        for param in rest[l + 1..r].split(',') {
                            if let Some(first) = param.split_whitespace().next() {
                                tokens.push(first);
                            }
                        }
                    }
                }
                for tok in tokens {
                    let tok = tok.trim_matches(|c| c == '*' || c == ';');
                    if !tok.is_empty() && !defined.contains(tok) {
                        unknown_types.insert(tok.to_string());
                    }
                }
            }
        }
        if !unknown_types.is_empty() {
            let mut sorted: Vec<String> = unknown_types.into_iter().collect();
            sorted.sort();
            failures.push(format!(
                "module headers use types not defined in wince_types.h: {sorted:?}"
            ));
        }
    }
    let all_def = kit.join("def").join("ALL.def");
    if !all_def.exists() {
        failures.push("def/ALL.def missing".into());
    } else {
        let listed: HashSet<String> = read_text_lossy(&all_def)
            .lines()
            .filter(|l| l.starts_with("MODULE "))
            .filter_map(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
            .collect();
        let want: HashSet<String> = modules
            .iter()
            .map(|m| json_str(m.get("def")))
            .collect();
        if listed != want {
            let mut missing: Vec<String> =
                want.difference(&listed).cloned().collect();
            missing.sort();
            let mut extra: Vec<String> =
                listed.difference(&want).cloned().collect();
            extra.sort();
            failures.push(format!(
                "ALL.def lists {} modules, manifest has {}; missing={:?} extra={:?}",
                listed.len(),
                want.len(),
                &missing[..missing.len().min(5)],
                &extra[..extra.len().min(5)]
            ));
        }
        // ALL.def row values and order vs manifest modules
        // (cycle 321 / P157): EXPORTS/SIZE/SHA256 are duplicated
        // surface, and rows follow manifest module order.  This
        // also makes a manifest-only sha256 edit detectable.
        let rows: Vec<Vec<String>> = read_text_lossy(&all_def)
            .lines()
            .filter(|l| l.starts_with("MODULE "))
            .map(|l| {
                l.split_whitespace().map(|t| t.to_string()).collect()
            })
            .collect();
        if rows.len() == modules.len() {
            for (row, module) in rows.iter().zip(modules.iter()) {
                let field = |key: &str| {
                    row.iter()
                        .position(|t| t == key)
                        .and_then(|i| row.get(i + 1))
                        .cloned()
                };
                let ok = row.get(1).map(|s| s.as_str())
                    == module.get("def").and_then(|v| v.as_str())
                    && field("EXPORTS").and_then(|v| v.parse::<i64>().ok())
                        == module.get("exports").and_then(|v| v.as_i64())
                    && field("SIZE").and_then(|v| {
                        i64::from_str_radix(
                            v.trim_start_matches("0x"),
                            16,
                        )
                        .ok()
                    }) == module.get("size").and_then(|v| v.as_i64())
                    && field("SHA256").as_deref()
                        == module.get("sha256").and_then(|v| v.as_str());
                if !ok {
                    failures.push(format!(
                        "ALL.def row for {} disagrees with manifest module row (order/exports/size/sha256)",
                        json_str(module.get("name"))
                    ));
                    break;
                }
            }
        }
    }
    // Umbrella split (SDK/WDK practice): wince.h/windows.h is
    // the user-mode surface, wince_kernel.h the kernel-space
    // modules, wince_driver.h the stream-driver modules.
    // Classification comes from the manifest context (space by
    // ImageBase, stream-driver by export pattern); older kits
    // without context fall back to ImageBase for space and
    // skip the driver check.
    let module_space = |m: &Json| -> String {
        let ctx = m.get("context").cloned().unwrap_or(Json::Obj(Vec::new()));
        let space = json_str(ctx.get("space"));
        if space == "kernel" || space == "user" {
            space
        } else if json_i64(m.get("image_base")) >= 0x8000_0000 {
            "kernel".into()
        } else {
            "user".into()
        }
    };
    let check_umbrella = |file: &str,
                          want: HashSet<String>,
                          want_order: Vec<String>,
                          failures: &mut Vec<String>| {
        let path = kit.join("include").join(file);
        if !path.exists() {
            failures.push(format!("include/{file} missing"));
            return;
        }
        let text = read_text_lossy(&path);
        let included = find_includes(&text);
        // Canonical include order and no duplicates (cycle 321 /
        // P157): wince_types.h first, then module headers in
        // manifest order (wince.h carries winsock.h first under
        // its LEAN conditional).  Harmless to compilers, exact
        // on every kit generation measured.
        let included_list: Vec<String> = text
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("#include \"")
                    .and_then(|r| r.strip_suffix("\""))
                    .map(|s| s.to_string())
            })
            .collect();
        if included_list.len() != included.len() {
            failures.push(format!(
                "{file} includes a header more than once"
            ));
        }
        if included == want && included_list != want_order {
            failures.push(format!(
                "{file} include order differs from the generated canonical order"
            ));
        }
        if included != want {
            let mut missing: Vec<String> =
                want.difference(&included).cloned().collect();
            missing.sort();
            let mut extra: Vec<String> =
                included.difference(&want).cloned().collect();
            extra.sort();
            failures.push(format!(
                "{file} includes {} headers, expected {}; missing={:?} extra={:?}",
                included.len(),
                want.len(),
                &missing[..missing.len().min(5)],
                &extra[..extra.len().min(5)]
            ));
        }
    };
    let mut want_user: HashSet<String> = modules
        .iter()
        .filter(|m| module_space(m) == "user")
        .map(|m| json_str(m.get("header")))
        .collect();
    want_user.insert("wince_types.h".into());
    let user_order: Vec<String> = {
        let headers: Vec<String> = modules
            .iter()
            .filter(|m| module_space(m) == "user")
            .map(|m| json_str(m.get("header")))
            .collect();
        let mut order = vec!["wince_types.h".to_string()];
        if headers.iter().any(|h| h == "winsock.h") {
            order.push("winsock.h".to_string());
        }
        order.extend(
            headers.into_iter().filter(|h| h != "winsock.h"),
        );
        order
    };
    check_umbrella("wince.h", want_user, user_order, &mut failures);
    let mut want_kernel: HashSet<String> = modules
        .iter()
        .filter(|m| module_space(m) == "kernel")
        .map(|m| json_str(m.get("header")))
        .collect();
    want_kernel.insert("wince_types.h".into());
    let kernel_order: Vec<String> = std::iter::once(
        "wince_types.h".to_string(),
    )
    .chain(
        modules
            .iter()
            .filter(|m| module_space(m) == "kernel")
            .map(|m| json_str(m.get("header"))),
    )
    .collect();
    check_umbrella(
        "wince_kernel.h",
        want_kernel,
        kernel_order,
        &mut failures,
    );
    if modules.iter().any(|m| m.get("context").is_some()) {
        let mut want_driver: HashSet<String> = modules
            .iter()
            .filter(|m| {
                let ctx =
                    m.get("context").cloned().unwrap_or(Json::Obj(Vec::new()));
                !matches!(ctx.get("stream_driver"), None | Some(Json::Null))
            })
            .map(|m| json_str(m.get("header")))
            .collect();
        want_driver.insert("wince_types.h".into());
        let driver_order: Vec<String> =
            std::iter::once("wince_types.h".to_string())
                .chain(
                    modules
                        .iter()
                        .filter(|m| {
                            let ctx = m
                                .get("context")
                                .cloned()
                                .unwrap_or(Json::Obj(Vec::new()));
                            !matches!(
                                ctx.get("stream_driver"),
                                None | Some(Json::Null)
                            )
                        })
                        .map(|m| json_str(m.get("header"))),
                )
                .collect();
        check_umbrella(
            "wince_driver.h",
            want_driver,
            driver_order,
            &mut failures,
        );
    }
    if !kit.join("include").join("wince_types.h").exists() {
        failures.push("include/wince_types.h missing".into());
    } else {
        // Basic-type surface: existing WinCE code names these
        // types even though the coarse inferred prototypes do
        // not; a used-only closure once dropped all of them
        // and no check noticed.  UNDER_CE is the presence
        // flag 1, the version macro is _WIN32_WCE.
        let types = read_text_lossy(
            &kit.join("include").join("wince_types.h"),
        );
        for name in [
            "HWND", "HMODULE", "HANDLE", "HINSTANCE", "UINT",
            "RECT", "POINT", "CRITICAL_SECTION", "SOCKET",
        ] {
            if !types.contains(&format!("{name};"))
                && !types.contains(&format!(" {name} "))
            {
                failures.push(format!(
                    "include/wince_types.h lacks basic type {name}"
                ));
            }
        }
        if !types.contains("#define UNDER_CE 1") {
            failures.push(
                "include/wince_types.h: UNDER_CE is not the presence flag 1"
                    .into(),
            );
        }
    }
    // Every module header carries its own extern "C" guard so
    // C++ code includes it as written, and the Winsock 2
    // include in wince.h is WIN32_LEAN_AND_MEAN-conditional.
    for module in &modules {
        let header_name = json_str(module.get("header"));
        let hdr_path = kit.join("include").join(&header_name);
        if hdr_path.exists() {
            let text = read_text_lossy(&hdr_path);
            if !text.contains("extern \"C\" {") {
                failures.push(format!(
                    "{header_name}: no extern \"C\" guard"
                ));
            }
        }
    }
    let wince_h_path = kit.join("include").join("wince.h");
    if wince_h_path.exists() {
        let text = read_text_lossy(&wince_h_path);
        if text.contains("#include \"winsock2.h\"")
            && !text.contains(
                "#ifndef WIN32_LEAN_AND_MEAN\n#include \"winsock2.h\"",
            )
        {
            failures.push(
                "include/wince.h: winsock2.h is not WIN32_LEAN_AND_MEAN-conditional"
                    .into(),
            );
        }
    }
    let windows_h = kit.join("include").join("windows.h");
    if windows_h.exists() {
        let text = read_text_lossy(&windows_h);
        if !text.contains("#include \"wince.h\"") {
            failures.push(
                "include/windows.h does not include \"wince.h\"".into(),
            );
        }
        // windows.h is a fixed template (cycle 321 / P157): its
        // only define is the include guard and its only include
        // is wince.h, so an added define/include is surface
        // drift even when harmless.
        let defines: Vec<&str> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("#define "))
            .map(|r| r.split_whitespace().next().unwrap_or(""))
            .collect();
        if defines != ["WINCE_WINDOWS_H"] {
            failures.push(format!(
                "include/windows.h defines {defines:?}, expected only the WINCE_WINDOWS_H guard"
            ));
        }
        let includes: Vec<String> = text
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("#include \"")
                    .and_then(|r| r.strip_suffix("\""))
                    .map(|s| s.to_string())
            })
            .collect();
        if includes != ["wince.h"] {
            failures.push(format!(
                "include/windows.h includes {includes:?}, expected only wince.h"
            ));
        }
    }
    for gone in ["ws2.h", "shlwapi.h"] {
        if kit.join("include").join(gone).exists() {
            failures.push(format!(
                "include/{gone} must not exist (no alias/shim headers)"
            ));
        }
    }
    let inc_dir = kit.join("include");
    if inc_dir.is_dir() {
        let kit_headers: HashSet<String> = glob_headers(&inc_dir)
            .iter()
            .filter_map(|p| {
                p.file_name().map(|s| s.to_string_lossy().into_owned())
            })
            .collect();
        let mut sorted_headers: Vec<String> = kit_headers
            .iter()
            .filter(|h| {
                *h != "windows.h"
                    && *h != "wince.h"
                    && *h != "wince_kernel.h"
                    && *h != "wince_driver.h"
            })
            .cloned()
            .collect();
        sorted_headers.sort();
        for hdr in sorted_headers {
            let text = read_text_lossy(&inc_dir.join(&hdr));
            if !text.contains("extern ") {
                let includes = find_includes(&text);
                let mut kit_includes: Vec<String> = includes
                    .into_iter()
                    .filter(|i| {
                        kit_headers.contains(i) && i != "wince_types.h"
                    })
                    .collect();
                kit_includes.sort();
                if !kit_includes.is_empty() {
                    failures.push(format!(
                        "include/{hdr} is an alias/shim header (declares nothing, only includes {kit_includes:?}); no shim headers are allowed"
                    ));
                }
            }
        }
    }
    // Kit top-level documents (cycle 305 / P145): README is
    // where annotation semantics are explained, modules.txt /
    // profile.txt / build-import-libs.sh are user-facing kit
    // surfaces; deleting any of them previously passed verify.
    for fname in [
        "README.txt",
        "modules.txt",
        "profile.txt",
        "build-import-libs.sh",
    ] {
        if !kit.join(fname).exists() {
            failures.push(format!("{fname} missing"));
        }
    }
    // Bundled-text numeric surface (cycle 321 / P157):
    // modules.txt / profile.txt restate manifest module rows
    // and counts; existence alone (305) let value edits pass.
    {
        let mtxt_path = kit.join("modules.txt");
        if mtxt_path.exists() {
            let mtxt = read_text_lossy(&mtxt_path);
            let rows: Vec<&str> = mtxt
                .lines()
                .filter(|l| l.starts_with("MODULE "))
                .collect();
            if rows.len() != modules.len() {
                failures.push(format!(
                    "modules.txt has {} MODULE rows, manifest has {} modules",
                    rows.len(),
                    modules.len()
                ));
            } else {
                for (row, module) in rows.iter().zip(modules.iter()) {
                    let kv = |key: &str| {
                        stated_int_after(row, &format!("{key} "))
                    };
                    let sha_ok = module
                        .get("sha256")
                        .and_then(|v| v.as_str())
                        .map(|sha| {
                            row.contains(&format!("SHA256 {sha}"))
                        })
                        .unwrap_or(true);
                    let size_ok = module
                        .get("size")
                        .and_then(|v| v.as_i64())
                        .map(|size| {
                            row.contains(&format!("SIZE 0x{size:08X}"))
                        })
                        .unwrap_or(true);
                    let ok = kv("EXPORTS")
                        == module.get("exports").and_then(|v| v.as_i64())
                        && kv("NAMED")
                            == module
                                .get("exports_named")
                                .and_then(|v| v.as_i64())
                        && kv("ORDINALONLY")
                            == module
                                .get("exports_ordinal_only")
                                .and_then(|v| v.as_i64())
                        && kv("FORWARDERS")
                            == module
                                .get("exports_forwarders")
                                .and_then(|v| v.as_i64())
                        && sha_ok
                        && size_ok;
                    if !ok {
                        failures.push(format!(
                            "modules.txt row for {} disagrees with manifest module row",
                            json_str(module.get("name"))
                        ));
                        break;
                    }
                }
            }
            let section_lines = mtxt
                .lines()
                .filter(|l| l.starts_with("  SECTION "))
                .count() as i64;
            let import_lines = mtxt
                .lines()
                .filter(|l| l.starts_with("  IMPORT "))
                .count() as i64;
            let sections_sum: i64 = modules
                .iter()
                .map(|m| json_i64(m.get("sections")))
                .sum();
            let imports_sum: i64 = modules
                .iter()
                .map(|m| json_i64(m.get("imports")))
                .sum();
            if section_lines != 0 && section_lines != sections_sum {
                failures.push(format!(
                    "modules.txt has {section_lines} SECTION lines, manifest sections sum to {sections_sum}"
                ));
            }
            if import_lines != 0 && import_lines != imports_sum {
                failures.push(format!(
                    "modules.txt has {import_lines} IMPORT lines, manifest imports sum to {imports_sum}"
                ));
            }
        }
        let profile_path = kit.join("profile.txt");
        if profile_path.exists() {
            let profile = read_text_lossy(&profile_path);
            let mut check_profile = |label: &str, want: Option<i64>| {
                if let (Some(stated), Some(want)) =
                    (stated_int_after(&profile, label), want)
                {
                    if stated != want {
                        failures.push(format!(
                            "profile.txt stated {label}{stated} != manifest {want}"
                        ));
                    }
                }
            };
            check_profile(
                "MODULES ",
                counts.get("modules").and_then(|v| v.as_i64()),
            );
            check_profile(
                "ROM_FILES ",
                counts.get("rom_files").and_then(|v| v.as_i64()),
            );
            check_profile(
                "FAT_FILES ",
                counts.get("fat_files").and_then(|v| v.as_i64()),
            );
            if let Some(load_base) =
                manifest.get("load_base").and_then(|v| v.as_i64())
            {
                if !profile
                    .contains(&format!("LOAD_BASE 0x{load_base:08X}"))
                {
                    failures.push(
                        "profile.txt LOAD_BASE disagrees with manifest load_base"
                            .into(),
                    );
                }
            }
        }
    }
    let cov_path = kit.join("COVERAGE.txt");
    if !cov_path.exists() {
        failures.push("COVERAGE.txt missing".into());
    } else {
        let cov = read_text_lossy(&cov_path);
        if !cov.contains("overall: PASS") {
            failures.push("COVERAGE.txt lacks 'overall: PASS'".into());
        }
        for key in [
            "provenance:",
            "sig:",
            "callsites:",
            "headers-compile:",
            "naming:",
        ] {
            if !cov.contains(key) {
                failures.push(format!("COVERAGE.txt lacks '{key}' line"));
            }
        }
        // Stated sig numbers must agree with manifest counts
        // (cycle 305 / P145) when both are present.
        let stated_after = |label: &str| -> Option<i64> {
            let idx = cov.find(label)?;
            let tail = cov[idx + label.len()..].trim_start();
            let digits: String =
                tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        };
        for (label, count_key) in [
            ("sig_inferred ", "sig_inferred"),
            ("sig_unknown ", "sig_unknown"),
            ("sig: inferred ", "sig_inferred"),
        ] {
            if let (Some(stated), Some(want)) = (
                stated_after(label),
                counts.get(count_key).and_then(|v| v.as_i64()),
            ) {
                if stated != want {
                    failures.push(format!(
                        "COVERAGE.txt stated {label}{stated} != manifest counts.{count_key} {want}"
                    ));
                }
            }
        }
        // Remaining COVERAGE stated numbers vs manifest counts,
        // line-scoped so labels cannot cross-match (cycle 321 /
        // P157).  Lines or counts absent in older kits skip.
        {
            let cov_line = |prefix: &str| -> &str {
                cov.lines()
                    .find(|l| l.starts_with(prefix))
                    .unwrap_or("")
            };
            let field = |key: &str| {
                counts.get(key).and_then(|v| v.as_i64())
            };
            let prov_field = |key: &str| {
                counts
                    .get("provenance")
                    .and_then(|p| p.get(key))
                    .and_then(|v| v.as_i64())
            };
            let reg_field = |key: &str| {
                counts
                    .get("registry")
                    .and_then(|p| p.get(key))
                    .and_then(|v| v.as_i64())
            };
            let checks: &[(&str, &str, Option<i64>)] = &[
                ("inventory:", "rom_files ", field("rom_files")),
                ("inventory:", "fat_files ", field("fat_files")),
                ("inventory:", "modules ", field("modules")),
                ("pe:", "modules_parsed ", field("modules")),
                ("pe:", "exports ", field("exports_total")),
                ("def:", "defs_written ",
                 field("modules").map(|m| m + 1)),
                ("def:", "modules ", field("modules")),
                ("header:", "headers_written ", field("modules")),
                ("provenance:", "shipped ", prov_field("shipped")),
                ("provenance:", "user_added ", prov_field("user_added")),
                ("provenance:", "runtime_generated ",
                 prov_field("runtime_generated")),
                ("provenance:", "unknown ", prov_field("unknown")),
                ("provenance:", "shipped_content ",
                 prov_field("shipped_content")),
                ("provenance:", "excluded ", prov_field("excluded")),
                ("sig:", "data_exports ", field("data_exports")),
                ("transparency:", "ghidra_second_opinions ",
                 field("ghidra_second_opinions")),
                ("transparency:", "retired_conflicts_restored ",
                 field("retired_conflicts_restored")),
                ("naming:", "named ", field("naming_named")),
                ("naming:", "pending-v3 ", field("naming_pending_v3")),
                ("naming:", "unknown ", field("naming_unknown")),
                ("naming:", "unparseable ", field("naming_unparseable")),
                ("naming:", "params_renamed ",
                 field("naming_params_renamed")),
                ("naming:", "named_normalized ",
                 field("naming_normalized")),
                ("callsites:", "exports_with_callsite_evidence ",
                 field("callsites_exports")),
                ("callsites:", "total_exports ", field("exports_total")),
                ("registry:", "keys ", reg_field("keys")),
                ("registry:", "values ", reg_field("values")),
                ("registry:", "files ", reg_field("default_registry_files")),
                ("registry:", "registrations ", reg_field("registrations")),
                ("registry:", "prefix_registrations ",
                 reg_field("prefix_registrations")),
                ("registry:", "dll_registrations ",
                 reg_field("dll_registrations")),
            ];
            for (prefix, label, want) in checks {
                if let (Some(stated), Some(want)) = (
                    stated_int_after(cov_line(prefix), label),
                    *want,
                ) {
                    if stated != want {
                        failures.push(format!(
                            "COVERAGE.txt {prefix} stated {label}{stated} != manifest {want}"
                        ));
                    }
                }
            }
            // Registry hive statement vs counts.registry.
            if let Some(hives) = reg_field("hives_found") {
                let line = cov_line("registry:");
                let ok = if hives == 0 {
                    line.contains("hives none found")
                        || !line.contains("hives")
                } else {
                    line.contains(&format!("hives {hives} found"))
                };
                if !line.is_empty() && !ok {
                    failures.push(format!(
                        "COVERAGE.txt registry hive statement disagrees with counts.registry.hives_found {hives}"
                    ));
                }
            }
        }
    }
    let inv_path = kit.join("inventory.txt");
    if !inv_path.exists() {
        failures.push("inventory.txt missing".into());
    } else {
        let inv_lines = read_text_lossy(&inv_path)
            .lines()
            .filter(|l| l.starts_with("FILE "))
            .count();
        let expect_inv = json_i64(counts.get("modules"))
            + json_i64(counts.get("rom_files"))
            + json_i64(counts.get("fat_files"));
        if inv_lines as i64 != expect_inv {
            failures.push(format!(
                "inventory.txt has {inv_lines} FILE lines, expected {expect_inv} (modules + rom_files + fat_files)"
            ));
        }
        // Inventory header counts and per-module FILE size/sha
        // vs manifest (cycle 321 / P157).
        let inv_text = read_text_lossy(&inv_path);
        for (label, key) in [
            ("ROM files ", "rom_files"),
            ("FAT files ", "fat_files"),
        ] {
            if let (Some(stated), Some(want)) = (
                stated_int_after(&inv_text, label),
                counts.get(key).and_then(|v| v.as_i64()),
            ) {
                if stated != want {
                    failures.push(format!(
                        "inventory.txt stated {label}{stated} != manifest counts.{key} {want}"
                    ));
                }
            }
        }
        let mut inv_by_sha: HashMap<String, i64> = HashMap::new();
        for line in inv_text.lines().filter(|l| l.starts_with("FILE ")) {
            if let (Some(sha_idx), Some(size)) = (
                line.find("SHA256 "),
                line.find("SIZE 0x").and_then(|i| {
                    let tail = &line[i + "SIZE 0x".len()..];
                    let hex: String = tail
                        .chars()
                        .take_while(|c| c.is_ascii_hexdigit())
                        .collect();
                    i64::from_str_radix(&hex, 16).ok()
                }),
            ) {
                let sha: String = line[sha_idx + "SHA256 ".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                if sha.len() == 64 {
                    inv_by_sha.insert(sha, size);
                }
            }
        }
        for module in &modules {
            if let (Some(sha), Some(size)) = (
                module.get("sha256").and_then(|v| v.as_str()),
                module.get("size").and_then(|v| v.as_i64()),
            ) {
                match inv_by_sha.get(sha) {
                    Some(stated) if *stated == size => {}
                    _ => {
                        failures.push(format!(
                            "inventory.txt module FILE line for {} disagrees with manifest size/sha256",
                            json_str(module.get("name"))
                        ));
                        break;
                    }
                }
            }
        }
    }
    let reg_path = kit.join("registry.txt");
    if !reg_path.exists() {
        failures.push("registry.txt missing".into());
    } else {
        let reg = read_text_lossy(&reg_path);
        if reg.contains("HKCU") && !reg.contains("no HKCU") {
            failures.push(
                "registry.txt mentions HKCU data (must be HKLM-only)".into(),
            );
        }
        // Default-registry (.fdf) record (cycle 132 / P74):
        // registry.txt states parsed keys/values/registrations
        // and lists one REGISTER line per registration key;
        // both must agree with manifest counts.registry when
        // present (older kits without it only need the stated
        // counts).
        let stated = |label: &str| -> Option<i64> {
            reg.split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find(|w| w[0] == label)
                .and_then(|w| {
                    w[1].trim_end_matches(['.', ',']).parse::<i64>().ok()
                })
        };
        match (stated("keys"), stated("values")) {
            (Some(_), Some(_)) => {}
            _ => failures.push(
                "registry.txt does not state parsed key/value counts".into(),
            ),
        }
        if let Some(reg_counts) = counts.get("registry") {
            for (label, field) in [
                ("files", "default_registry_files"),
                ("keys", "keys"),
                ("values", "values"),
                ("registrations", "registrations"),
                ("prefix_registrations", "prefix_registrations"),
                ("dll_registrations", "dll_registrations"),
            ] {
                let expect = json_i64(reg_counts.get(field));
                if stated(label) != Some(expect) {
                    failures.push(format!(
                        "registry.txt stated {label} {:?} != manifest counts.registry.{field} {expect}",
                        stated(label)
                    ));
                }
            }
            if let Some(hives) =
                reg_counts.get("hives_found").and_then(|v| v.as_i64())
            {
                let ok = if hives == 0 {
                    reg.contains("No registry hives")
                        || !reg.contains("registry hive file(s) found")
                } else {
                    reg.contains(&format!(
                        "{hives} registry hive file(s) found"
                    ))
                };
                if !ok {
                    failures.push(format!(
                        "registry.txt hive statement disagrees with counts.registry.hives_found {hives}"
                    ));
                }
            }
            let register_lines = reg
                .lines()
                .filter(|l| l.starts_with("REGISTER "))
                .count() as i64;
            let expect_regs = json_i64(reg_counts.get("registrations"));
            if register_lines != expect_regs {
                failures.push(format!(
                    "registry.txt has {register_lines} REGISTER lines, \
                     expected {expect_regs} (manifest counts.registry.registrations)"
                ));
            }
        }
    }
    let prov_path = kit.join("provenance.json");
    if !prov_path.exists() {
        failures.push("provenance.json missing".into());
    } else {
        let prov = match std::fs::read_to_string(&prov_path)
            .map_err(|e| e.to_string())
            .and_then(|text| Json::parse(&text))
        {
            Ok(p) => Some(p),
            Err(exc) => {
                failures.push(format!(
                    "provenance.json does not parse: {exc}"
                ));
                None
            }
        };
        if let Some(prov) = prov {
            let keys: HashSet<String> =
                prov.fields().iter().map(|(k, _)| k.clone()).collect();
            let base: HashSet<String> = [
                "tool", "image", "files", "modules", "excluded", "counts",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let mut with_checks = base.clone();
            with_checks.insert("checks".into());
            if keys != base && keys != with_checks {
                let mut sorted: Vec<String> = keys.into_iter().collect();
                sorted.sort();
                failures.push(format!(
                    "provenance.json keys unexpected: {sorted:?}"
                ));
            }
            if let Some(checks) = prov.get("checks") {
                if !matches!(checks, Json::Obj(_)) {
                    failures.push(
                        "provenance.json checks is not an object".into(),
                    );
                } else {
                    for name in ["registry", "flash_folders", "content_data"] {
                        let entry = checks.get(name);
                        let ok = entry
                            .map(|e| {
                                matches!(e, Json::Obj(_))
                                    && e.get("status")
                                        .map(|s| matches!(s, Json::Str(_)))
                                        .unwrap_or(false)
                            })
                            .unwrap_or(false);
                        if !ok {
                            failures.push(format!(
                                "provenance.json checks.{name} missing status"
                            ));
                        }
                    }
                }
            }
            if let Some(sc) = prov
                .get("counts")
                .and_then(|c| c.get("shipped_content"))
            {
                let ok = sc.as_i64().map(|v| v >= 0).unwrap_or(false);
                if !ok {
                    failures.push(
                        "provenance.json counts.shipped_content is not a non-negative integer"
                            .into(),
                    );
                }
            }
            let mut kit_mod_rows: HashMap<String, Json> = HashMap::new();
            if let Some(rows) = prov.get("modules").and_then(|v| v.as_arr()) {
                for row in rows {
                    let key = match row.get("path").and_then(|v| v.as_str()) {
                        Some(p) if !p.is_empty() => norm_path(p),
                        _ => json_str(row.get("name")).to_lowercase(),
                    };
                    kit_mod_rows.insert(key, row.clone());
                }
            }
            for module in &modules {
                let key = match module.get("path").and_then(|v| v.as_str()) {
                    Some(p) if !p.is_empty() => norm_path(p),
                    _ => json_str(module.get("name")).to_lowercase(),
                };
                let name = json_str(module.get("name"));
                match kit_mod_rows.get(&key) {
                    None => failures.push(format!(
                        "{name}: no provenance module row"
                    )),
                    Some(row) => {
                        if row.get("class").and_then(|v| v.as_str())
                            != Some("SHIPPED")
                        {
                            failures.push(format!(
                                "{name}: in kit but provenance class is {}",
                                json_str(row.get("class"))
                            ));
                        } else if !row
                            .get("evidence")
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                        {
                            failures.push(format!(
                                "{name}: provenance row has no evidence"
                            ));
                        } else if !row
                            .get("in_kit")
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                        {
                            failures.push(format!(
                                "{name}: provenance says not in kit"
                            ));
                        }
                    }
                }
            }
            let bad_in_kit: Vec<String> = prov
                .get("modules")
                .and_then(|v| v.as_arr())
                .map(|rows| {
                    rows.iter()
                        .filter(|row| {
                            row.get("in_kit")
                                .map(|v| v.truthy())
                                .unwrap_or(false)
                                && matches!(
                                    row.get("class")
                                        .and_then(|v| v.as_str()),
                                    Some("USER_ADDED")
                                        | Some("RUNTIME_GENERATED")
                                        | Some("SHIPPED_CONTENT")
                                )
                        })
                        .map(|row| json_str(row.get("name")))
                        .collect()
                })
                .unwrap_or_default();
            if !bad_in_kit.is_empty() {
                failures.push(format!(
                    "USER_ADDED/RUNTIME_GENERATED/SHIPPED_CONTENT modules in kit: {:?}",
                    &bad_in_kit[..bad_in_kit.len().min(5)]
                ));
            }
            if let Some(rows) = prov.get("files").and_then(|v| v.as_arr()) {
                for row in rows {
                    if !row.get("class").map(|v| v.truthy()).unwrap_or(false)
                        || !row
                            .get("evidence")
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                    {
                        failures.push(format!(
                            "provenance file row without class/evidence: {}",
                            json_str(row.get("path"))
                        ));
                        break;
                    }
                }
            }
            if let Some(rows) = prov.get("excluded").and_then(|v| v.as_arr())
            {
                for row in rows {
                    if !row
                        .get("reason")
                        .map(|v| v.truthy())
                        .unwrap_or(false)
                    {
                        failures.push(format!(
                            "excluded row without reason: {}",
                            json_str(row.get("path"))
                        ));
                        break;
                    }
                }
            }
            let pc = prov.get("counts").cloned().unwrap_or(Json::Null);
            if counts.get("provenance") != Some(&pc) {
                failures.push(
                    "manifest provenance counts != provenance.json counts"
                        .into(),
                );
            }
            // Provenance counts recomputed from its own rows
            // (cycle 321 / P157): class counts are the file-row
            // class totals, excluded is the excluded-row total,
            // and counts.modules_excluded is the module rows not
            // in the kit.
            if let Some(file_rows) =
                prov.get("files").and_then(|v| v.as_arr())
            {
                for (count_key, class) in [
                    ("shipped", "SHIPPED"),
                    ("user_added", "USER_ADDED"),
                    ("runtime_generated", "RUNTIME_GENERATED"),
                    ("unknown", "UNKNOWN"),
                    ("shipped_content", "SHIPPED_CONTENT"),
                ] {
                    if let Some(want) =
                        pc.get(count_key).and_then(|v| v.as_i64())
                    {
                        let got = file_rows
                            .iter()
                            .filter(|r| {
                                r.get("class").and_then(|v| v.as_str())
                                    == Some(class)
                            })
                            .count() as i64;
                        if want != got {
                            failures.push(format!(
                                "provenance counts.{count_key} {want} != file rows of class {class} {got}"
                            ));
                        }
                    }
                }
            }
            if let (Some(want), Some(rows)) = (
                pc.get("excluded").and_then(|v| v.as_i64()),
                prov.get("excluded").and_then(|v| v.as_arr()),
            ) {
                if want != rows.len() as i64 {
                    failures.push(format!(
                        "provenance counts.excluded {want} != excluded rows {}",
                        rows.len()
                    ));
                }
            }
            if let (Some(want), Some(rows)) = (
                counts.get("modules_excluded").and_then(|v| v.as_i64()),
                prov.get("modules").and_then(|v| v.as_arr()),
            ) {
                let got = rows
                    .iter()
                    .filter(|r| {
                        !r.get("in_kit")
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                    })
                    .count() as i64;
                if want != got {
                    failures.push(format!(
                        "manifest counts.modules_excluded {want} != provenance module rows not in kit {got}"
                    ));
                }
            }
        }
    }
    let headers = if inc_dir.exists() {
        glob_headers(&inc_dir)
    } else {
        Vec::new()
    };
    if headers.is_empty() {
        failures.push("no headers to compile".into());
    }
    // Header guards must be unique: a module header whose
    // guard equals an umbrella header's guard silently
    // suppresses whichever is included second, and a plain
    // compile of each header alone cannot see that.
    {
        let mut guards: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for hdr in &headers {
            let Ok(text) = std::fs::read_to_string(hdr) else {
                continue;
            };
            let name = hdr
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            for line in text.lines().take(40) {
                if let Some(g) = line.trim().strip_prefix("#ifndef ") {
                    let g = g.trim().to_string();
                    if let Some(prev) = guards.insert(g.clone(), name.clone()) {
                        failures.push(format!(
                            "header guard {g} shared by {prev} and {name}"
                        ));
                    }
                    break;
                }
            }
        }
    }
    // Include-order and macro-mode combinations: each TU
    // must compile and the umbrella guards must actually be
    // defined afterwards (a suppressed umbrella compiles
    // cleanly, so visibility is checked explicitly).
    {
        let combos: &[(&str, &str)] = &[
            (
                "umbrellas-forward",
                "#include \"windows.h\"\n#include \"wince_kernel.h\"\n#include \"wince_driver.h\"\n#ifndef WINCE_WINDOWS_H\n#error windows umbrella suppressed\n#endif\n#ifndef WINCE_KERNEL_H\n#error kernel umbrella suppressed\n#endif\n#ifndef WINCE_DRIVER_H\n#error driver umbrella suppressed\n#endif\n",
            ),
            (
                "umbrellas-reverse",
                "#include \"wince_driver.h\"\n#include \"wince_kernel.h\"\n#include \"windows.h\"\n#ifndef WINCE_WINDOWS_H\n#error windows umbrella suppressed\n#endif\n#ifndef WINCE_KERNEL_H\n#error kernel umbrella suppressed\n#endif\n#ifndef WINCE_DRIVER_H\n#error driver umbrella suppressed\n#endif\n",
            ),
            (
                "strict-opaque",
                "#define WINCE_KIT_STRICT_OPAQUE 1\n#include \"windows.h\"\n",
            ),
            (
                "kernel-decls",
                "#define WINCE_KIT_KERNEL_DECLS 1\n#include \"wince_kernel.h\"\n",
            ),
            (
                "posix-decls",
                "#define WINCE_KIT_POSIX_DECLS 1\n#include \"windows.h\"\n",
            ),
            (
                "lean-and-mean",
                "#define WIN32_LEAN_AND_MEAN 1\n#include \"windows.h\"\n",
            ),
        ];
        let scratch = std::env::temp_dir()
            .join(format!("wince-verify-combos-{}", std::process::id()));
        if std::fs::create_dir_all(&scratch).is_ok() {
            for (name, body) in combos {
                let tu = scratch.join(format!("{name}.c"));
                if std::fs::write(&tu, body).is_err() {
                    continue;
                }
                let output = std::process::Command::new(&clang)
                    .args(CLANG_FLAGS)
                    .arg("-x")
                    .arg("c")
                    .arg("-I")
                    .arg(&inc_dir)
                    .arg(&tu)
                    .output();
                let ok = matches!(&output, Ok(out) if out.status.success());
                if !ok {
                    let detail = match &output {
                        Ok(out) => String::from_utf8_lossy(&out.stderr)
                            .lines()
                            .take(3)
                            .collect::<Vec<_>>()
                            .join(" | "),
                        Err(e) => e.to_string(),
                    };
                    failures.push(format!(
                        "include combination {name} does not compile: {detail}"
                    ));
                }
            }
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }
    // Compile every header as both C and C++: the kit is
    // included from both, and a declaration that only parses
    // as C (or loses its extern "C" guard) breaks C++ users.
    let mut compile_failures: Vec<String> = Vec::new();
    for hdr in &headers {
        for lang in ["c", "c++"] {
            let output = std::process::Command::new(&clang)
                .args(CLANG_FLAGS)
                .arg("-x")
                .arg(lang)
                .arg("-I")
                .arg(&inc_dir)
                .arg(hdr)
                .output();
            let (ok, stderr) = match output {
                Ok(out) => (
                    out.status.success(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                ),
                Err(e) => (false, e.to_string()),
            };
            if !ok {
                let hdr_name = hdr
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                compile_failures.push(format!("{hdr_name} ({lang})"));
                let first_lines: Vec<&str> =
                    stderr.trim().lines().take(3).collect();
                failures.push(format!(
                    "header does not compile as {lang}: {hdr_name}: {first_lines:?}"
                ));
            }
        }
    }
    if !compile_failures.is_empty() {
        failures.push(format!(
            "{} header compilations failed",
            compile_failures.len()
        ));
    }
    // Import-library / link stage: every def must build an
    // import library with llvm-dlltool, and a smoke object
    // referencing sample exports must link against them.
    // Skipped when the LLVM tools are not available (the def
    // and summary checks above still apply).
    verify_link_stage(kit, &modules, &clang, &mut failures);
    if let Some(old_kit) = old_kit {
        let old_def_dir = Path::new(old_kit).join("def");
        if !old_def_dir.exists() {
            failures.push(format!(
                "old kit def dir missing: {}",
                old_def_dir.display()
            ));
        } else {
            let mut excluded_basenames: HashSet<String> = HashSet::new();
            if prov_path.exists() {
                if let Ok(text) = std::fs::read_to_string(&prov_path) {
                    if let Ok(prov) = Json::parse(&text) {
                        if let Some(rows) =
                            prov.get("excluded").and_then(|v| v.as_arr())
                        {
                            for row in rows {
                                let path = json_str(row.get("path"));
                                excluded_basenames.insert(
                                    path.rsplit('\\')
                                        .next()
                                        .unwrap_or("")
                                        .to_lowercase(),
                                );
                            }
                        }
                        if let Some(rows) =
                            prov.get("files").and_then(|v| v.as_arr())
                        {
                            for row in rows {
                                if !row
                                    .get("in_kit")
                                    .map(|v| v.truthy())
                                    .unwrap_or(false)
                                {
                                    let path = json_str(row.get("path"));
                                    excluded_basenames.insert(
                                        path.rsplit('\\')
                                            .next()
                                            .unwrap_or("")
                                            .to_lowercase(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            let mut missing: Vec<String> = Vec::new();
            let mut checked = 0usize;
            for old_def in glob_defs(&old_def_dir) {
                if old_def
                    .file_name()
                    .map(|s| s == "ALL.def")
                    .unwrap_or(false)
                {
                    continue;
                }
                let (_lib, old_exports) =
                    parse_def(&read_text_lossy(&old_def));
                let stem = path_stem(&old_def);
                let candidates: Vec<&Json> = modules
                    .iter()
                    .filter(|m| {
                        let name = json_str(m.get("name"));
                        let mstem = match name.rsplit_once('.') {
                            Some((s, _)) => s.to_string(),
                            None => name,
                        };
                        mstem.to_lowercase() == stem.to_lowercase()
                    })
                    .collect();
                if candidates.is_empty() {
                    let named_old: Vec<&str> = old_exports
                        .iter()
                        .filter(|(_, _, nn, _)| !nn)
                        .map(|(n, _, _, _)| n.as_str())
                        .collect();
                    if !named_old.is_empty() {
                        let explained = ["dll", "exe", "cpl"].iter().any(
                            |ext| {
                                excluded_basenames.contains(&format!(
                                    "{}.{ext}",
                                    stem.to_lowercase()
                                ))
                            },
                        );
                        if !explained {
                            missing.push(format!(
                                "{stem}: module absent from new kit, {} old exports",
                                named_old.len()
                            ));
                        }
                    }
                    continue;
                }
                let have = new_names
                    .get(&json_str(candidates[0].get("name")).to_lowercase())
                    .cloned()
                    .unwrap_or_default();
                for (oname, _ordinal, _noname, _data) in &old_exports {
                    checked += 1;
                    if !have.contains(oname) {
                        missing.push(format!(
                            "{}: old export {oname} missing from new kit",
                            json_str(candidates[0].get("name"))
                        ));
                    }
                }
            }
            if !missing.is_empty() {
                failures.push(format!(
                    "old-kit subset FAIL: {} missing (checked {checked}); e.g. {:?}",
                    missing.len(),
                    &missing[..missing.len().min(5)]
                ));
            }
        }
    }
    (failures.is_empty(), failures)
}

fn find_tool(candidates: &[&str], clang: &str) -> Option<PathBuf> {
    for cand in candidates {
        if let Some(p) = which(cand) {
            return Some(p);
        }
    }
    // Sibling of the resolved clang binary (llvm-dlltool sits
    // next to clang-18 in LLVM installs).
    if let Some(clang_path) = which(clang) {
        // Resolve symlinks: /usr/local/bin/clang may point
        // into the LLVM install dir that holds llvm-dlltool.
        let clang_path = std::fs::canonicalize(&clang_path)
            .unwrap_or(clang_path);
        if let Some(dir) = clang_path.parent() {
            for cand in candidates {
                let p = dir.join(cand);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn verify_link_stage(
    kit: &Path,
    modules: &[Json],
    clang: &str,
    failures: &mut Vec<String>,
) {
    let Some(dlltool) = find_tool(&["llvm-dlltool-18", "llvm-dlltool"], clang)
    else {
        return;
    };
    // Scratch dir: system temp, falling back to inside the
    // kit (removed afterwards) when temp is unavailable.
    let pid = std::process::id();
    // Probe with a real write: a full tmpfs still allows
    // creating the directory, and dlltool would then fail
    // with IO errors that look like def breakage.
    let usable = |dir: &Path| -> bool {
        if std::fs::create_dir_all(dir).is_err() {
            return false;
        }
        let probe = dir.join(".probe");
        let ok = std::fs::write(&probe, vec![0u8; 1 << 20]).is_ok();
        let _ = std::fs::remove_file(&probe);
        ok
    };
    let mut scratch = std::env::temp_dir().join(format!("wince-verify-{pid}"));
    if !usable(&scratch) {
        let _ = std::fs::remove_dir_all(&scratch);
        scratch = kit.join(format!(".verify-tmp-{pid}"));
        if !usable(&scratch) {
            let _ = std::fs::remove_dir_all(&scratch);
            return;
        }
    }
    let result = verify_link_stage_inner(kit, modules, clang, &dlltool, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    failures.extend(result);
}

fn verify_link_stage_inner(
    kit: &Path,
    modules: &[Json],
    clang: &str,
    dlltool: &Path,
    scratch: &Path,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut libs: Vec<PathBuf> = Vec::new();
    for module in modules {
        let name = json_str(module.get("name"));
        let def_name = json_str(module.get("def"));
        if json_i64(module.get("exports")) == 0 {
            continue;
        }
        let stem = def_name.trim_end_matches(".def");
        let lib = scratch.join(format!("lib{stem}.lib"));
        let output = std::process::Command::new(dlltool)
            .arg("-m")
            .arg("arm")
            .arg("--output-lib")
            .arg(&lib)
            .arg("--input-def")
            .arg(kit.join("def").join(&def_name))
            .output();
        match output {
            Ok(out) if out.status.success() && lib.exists() => libs.push(lib),
            Ok(out) => failures.push(format!(
                "{name}: llvm-dlltool failed on {def_name}: {}",
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or("")
            )),
            Err(e) => failures.push(format!(
                "{name}: llvm-dlltool could not run: {e}"
            )),
        }
        if failures.len() >= 5 {
            return failures;
        }
    }
    // Link smoke: reference one named function export from
    // each of the first few modules with unique names, so a
    // def/header name break shows up as an unresolved symbol.
    let Some(lld) = find_tool(&["lld-link", "ld.lld", "lld"], clang) else {
        return failures;
    };
    let mut symbols: Vec<String> = Vec::new();
    for module in modules {
        if symbols.len() >= 8 {
            break;
        }
        let def_name = json_str(module.get("def"));
        let (_, defs) =
            parse_def(&read_text_lossy(&kit.join("def").join(&def_name)));
        if let Some((sym, _, _, _)) = defs.iter().find(|(n, _, nn, d)| {
            // lld refuses to import DllMain (it is the DLL
            // entry point, not an importable symbol).
            !nn && !d && n != "DllMain"
                && n.chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !symbols.contains(n)
        }) {
            symbols.push(sym.clone());
        }
    }
    if symbols.is_empty() {
        return failures;
    }
    let mut src = String::new();
    for sym in &symbols {
        src.push_str(&format!("extern char {sym};\n"));
    }
    src.push_str("void *verify_refs[] = {");
    for sym in &symbols {
        src.push_str(&format!("(void *)&{sym},"));
    }
    src.push_str("};\nvoid *verify_entry(void) { return verify_refs[0]; }\n");
    let src_path = scratch.join("verify_refs.c");
    let obj_path = scratch.join("verify_refs.obj");
    if std::fs::write(&src_path, &src).is_err() {
        return failures;
    }
    let compile = std::process::Command::new(clang)
        .args([
            "--target=thumbv7-windows-msvc",
            "-ffreestanding",
            "-fshort-wchar",
            "-c",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&obj_path)
        .output();
    match compile {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            failures.push(format!(
                "link smoke object does not compile: {}",
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or("")
            ));
            return failures;
        }
        Err(e) => {
            failures.push(format!("link smoke compile could not run: {e}"));
            return failures;
        }
    }
    // lld decides its flavor from argv[0]; invoke through an
    // lld-link symlink when the binary is named ld.lld/lld.
    let linker = if lld
        .file_name()
        .map(|n| n == "lld-link")
        .unwrap_or(false)
    {
        lld.clone()
    } else {
        let link = scratch.join("lld-link");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&lld, &link);
        }
        if link.exists() {
            link
        } else {
            lld.clone()
        }
    };
    let exe_path = scratch.join("verify_refs.exe");
    let mut cmd = std::process::Command::new(&linker);
    cmd.arg("/machine:arm")
        .arg("/subsystem:console")
        .arg("/entry:verify_entry")
        .arg(format!("/out:{}", exe_path.display()))
        .arg(&obj_path);
    for lib in &libs {
        cmd.arg(lib);
    }
    match cmd.output() {
        Ok(out) if out.status.success() && exe_path.exists() => {}
        Ok(out) => failures.push(format!(
            "link smoke failed ({} symbols against {} import libs): {}",
            symbols.len(),
            libs.len(),
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .filter(|l| l.contains("error"))
                .take(3)
                .collect::<Vec<_>>()
                .join(" | ")
        )),
        Err(e) => failures.push(format!("link smoke could not run: {e}")),
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sig_mark_current_and_legacy_forms() {
        // Cycle 293 form.
        assert_eq!(
            parse_sig_mark("/* INFERRED (argc-confidence=high, evidence: x): F @1 */"),
            Some(("inferred", Some("high".to_string())))
        );
        // Pre-293 bare-tier form.
        assert_eq!(
            parse_sig_mark("/* INFERRED (medium, debug:x): F @1 */"),
            Some(("inferred", Some("medium".to_string())))
        );
        assert_eq!(
            parse_sig_mark("/* UNKNOWN SIGNATURE (argc-confidence=low, evidence: x): F @1 */"),
            Some(("unknown", Some("low".to_string())))
        );
        // Tierless UNKNOWN forms carry no tier to check.
        assert_eq!(
            parse_sig_mark("/* UNKNOWN SIGNATURE: F ordinal 1 - no evidence */"),
            Some(("unknown", None))
        );
        assert_eq!(parse_sig_mark("/* CONFIDENCE AXES: argc=high */"), None);
        assert_eq!(parse_sig_mark("extern DWORD F(DWORD a0);"), None);
    }

    #[test]
    fn interval_mark_forms() {
        let m = parse_interval_mark(
            "/* INTERVAL: argc body-use>=1 declared=3dword width=2 upper=unproven (declared is not a proven ceiling); type-classes ret={scalar:powerless} (see README) */",
        )
        .unwrap();
        assert_eq!(
            m,
            IntervalMark {
                data: false,
                lower: 1,
                declared: 3,
                width: 2,
                upper: "unproven".to_string(),
                variadic: false,
                powerless: false,
                type_classes: "ret={scalar:powerless}".to_string(),
            }
        );
        let m = parse_interval_mark(
            "/* INTERVAL: argc body-use>=0 declared=1dword width=1 upper=psl-info-exact (descriptor-info argc; proven ceiling); variadic: declared is the fixed part only, interval open above; powerless: unknown placeholder, declared form is not a claim; type-classes ret={void} */",
        )
        .unwrap();
        assert!(m.variadic && m.powerless);
        assert_eq!(m.upper, "psl-info-exact");
        let m = parse_interval_mark(
            "/* INTERVAL: data export; no signature interval */",
        )
        .unwrap();
        assert!(m.data);
        assert_eq!(parse_interval_mark("/* INFERRED (high, x) */"), None);
    }

    #[test]
    fn residual_surface_parsers() {
        // Cycle 321 / P157 naming forms.
        assert_eq!(
            naming_form("/* NAMING-GENERATED (high): F -- names are evidence-derived, NOT documented names."),
            Some("evidence")
        );
        assert_eq!(
            naming_form("/* NAMING-GENERATED (none): F -- placeholder prototype kept as-is; x */"),
            Some("none")
        );
        assert_eq!(
            naming_form("/* NAMING-PENDING (v3:dict-confirmed): F -- x */"),
            Some("pending")
        );
        assert_eq!(
            naming_form("/* NAMING-GENERATED: F -- input prototype could not be parsed; kept as-is. */"),
            Some("unparseable")
        );
        assert_eq!(naming_form("extern DWORD F(void);"), None);
        // Renamed-parameter arrows, varargs distinguished.
        assert_eq!(
            naming_arrow("   a0 -> dwCount [count, high: tag]"),
            Some(false)
        );
        assert_eq!(
            naming_arrow("   a2 -> ... [varargs, none: no direct tag]"),
            Some(true)
        );
        assert_eq!(naming_arrow("   a1 kept as placeholder (x)."), None);
        // Observed-annotation marks.
        assert_eq!(
            annotation_mark("/* OBSERVED ARG DOMAIN (compare-chain): arg1 is compared against 3 distinct small values (span 4) in the function body; x */"),
            Some(("compare-chain", Some(1)))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED ARG DOMAIN (bounds-check): arg0 is unsigned bounds-checked against 9 in the function body; x */"),
            Some(("bounds-check", Some(0)))
        );
        assert_eq!(
            annotation_mark("/* DATA OBSERVED: head initial-value class zero head; x */"),
            Some(("data", None))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED RETURN DOMAIN (negative-code): every return point x */"),
            Some(("negcode", None))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED ARG DIRECTION (read-only): body reads through arg2 (3 deref reads observed); x */"),
            Some(("dir-read", Some(2)))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED ARG DIRECTION (write-only): body writes through arg0 (1 deref writes observed); x */"),
            Some(("dir-write", Some(0)))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED ARG LOOP-COUNT: arg2 is decremented by 1 in place (subs rn,rn,#1 shape, 1 event(s) observed) with a conditional backward branch; x */"),
            Some(("loop-count", Some(2)))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED ARG UNREAD-OVERWRITE: arg1 (the last declared argument) is overwritten before it is read in the entry straight-line prefix; x */"),
            Some(("unread-ow", Some(1)))
        );
        assert_eq!(
            annotation_mark("/* OBSERVED RETURN SELECTION (constant-pair): the function body contains 1 return-deciding pair(s); x */"),
            Some(("sel-const", None))
        );
        assert_eq!(annotation_mark("/* INTERVAL: x */"), None);
        assert_eq!(stated_int_after("MODULES 185 ROM", "MODULES "), Some(185));
        assert_eq!(stated_int_after("185 bytes", ""), Some(185));
    }
}
