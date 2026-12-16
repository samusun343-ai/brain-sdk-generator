//! Kit verification: Rust port of `sdk/verify.py`.
//!
//! Checks manifest/def/header consistency, provenance, coverage
//! records, and compiles every header with clang for the WinCE
//! ARM target.  Optionally checks an old kit's exports are a
//! subset of the new kit (modulo provenance exclusions).

use crate::model::Json;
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
                          failures: &mut Vec<String>| {
        let path = kit.join("include").join(file);
        if !path.exists() {
            failures.push(format!("include/{file} missing"));
            return;
        }
        let included = find_includes(&read_text_lossy(&path));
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
    check_umbrella("wince.h", want_user, &mut failures);
    let mut want_kernel: HashSet<String> = modules
        .iter()
        .filter(|m| module_space(m) == "kernel")
        .map(|m| json_str(m.get("header")))
        .collect();
    want_kernel.insert("wince_types.h".into());
    check_umbrella("wince_kernel.h", want_kernel, &mut failures);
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
        check_umbrella("wince_driver.h", want_driver, &mut failures);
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
        if !reg.contains("keys 0") {
            failures.push(
                "registry.txt does not state parsed key count".into(),
            );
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
    let mut compile_failures: Vec<String> = Vec::new();
    for hdr in &headers {
        let output = std::process::Command::new(&clang)
            .args(CLANG_FLAGS)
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
            compile_failures.push(hdr_name.clone());
            let first_lines: Vec<&str> =
                stderr.trim().lines().take(3).collect();
            failures.push(format!(
                "header does not compile: {hdr_name}: {first_lines:?}"
            ));
        }
    }
    if !compile_failures.is_empty() {
        failures.push(format!(
            "{} headers failed to compile",
            compile_failures.len()
        ));
    }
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
