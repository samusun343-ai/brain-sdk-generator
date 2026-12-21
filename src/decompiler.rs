//! Internal decompiler execution. RetDec runs as a subprocess
//! on module bytes taken from the image (located via the same
//! environment variables / `~/opt` layout as the Python
//! implementation, cache format `decompiler-internal/` shared).
//! Targeted decompilation runs in-process with the pure-Rust
//! ghidra-decompiler crate (feature `ghidra-rust`, on by
//! default; see NOTICE).  There is no Java Ghidra subprocess:
//! the full-mode auto-analysis signatures it used to supply are
//! covered by the own-engine signature gate
//! (`layers_agree::own_sig_gate_enabled`).  No evidence file is
//! bundled; everything is derived from the input image.

use crate::callsites::export_key;
use crate::infer::{farr, fi, fs, obj};
use crate::layers_agree::{blocked_evidence, ghidra_admit, owncode_map, parse_filed_argc};
use crate::model::Json;
use crate::pdata::parse_pdata;
use crate::pe::parse_pe;
use crate::pseudo::{float_json, sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// v2: the cache key carries the derivation conditions (see
/// `cache_path`); v1 entries recorded no conditions and are
/// never reused, because a value derived under unknown
/// conditions (tool build, memory cap, selective name set)
/// cannot be shown to equal a fresh derivation.
const CACHE_VERSION: &str = "v2";
/// Bump when the in-process ghidra derivation changes shape
/// (entries, argc definition, engine crate version).
const GHIDRA_DERIVATION_VERSION: &str = "ghidra-decompiler-2.1.0/targeted-1";
const RETDEC_TIMEOUT_SEC: u64 = 900;
const RETDEC_MAX_MEMORY: u64 = 3 * 1024 * 1024 * 1024;

/// RetDec memory cap; `WINCE_RETDEC_MAX_MEMORY_MB` overrides it
/// for memory-tight hosts (a cold run was OOM-killed at the 3GiB
/// default alongside other work).  Default unchanged.
fn retdec_max_memory() -> u64 {
    std::env::var("WINCE_RETDEC_MAX_MEMORY_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|mb| *mb >= 256)
        .map(|mb| mb * 1024 * 1024)
        .unwrap_or(RETDEC_MAX_MEMORY)
}
const RETDEC_SELECT_CHUNK: usize = 25;

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn which(name: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn home_opt() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join("opt"))
}

pub fn find_retdec() -> Option<String> {
    if let Ok(cand) = std::env::var("WINCE_RETDEC") {
        if is_executable(Path::new(&cand)) {
            return Some(cand);
        }
    }
    if let Some(found) = which("retdec-decompiler") {
        return Some(found);
    }
    for root in [home_opt(), Some(PathBuf::from("/opt"))].into_iter().flatten() {
        let p = root.join("retdec").join("bin").join("retdec-decompiler");
        if is_executable(&p) {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

/// `candidate_modules(results, analyses, tool)`.
pub fn candidate_modules(results: &Json, analyses: &[Json], tool: &str) -> BTreeSet<String> {
    let owncode = owncode_map(analyses);
    let mut mods: BTreeSet<String> = BTreeSet::new();
    for (module, records) in results.fields() {
        let ml = module.to_lowercase();
        for (key, entry) in records.fields() {
            let tier = fs(entry, "sig_confidence");
            if tier != Some("low") && tier != Some("none") {
                continue;
            }
            if fs(entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked_evidence(entry) {
                continue;
            }
            let own = match owncode.get(&(ml.clone(), key.clone())) {
                Some(o) if o.truthy() => *o,
                _ => continue,
            };
            if tier == Some("low") {
                if tool == "retdec" {
                    let shape = fs(own, "wrapper_shape").unwrap_or("none");
                    if (shape == "none" || shape.is_empty())
                        && fi(own, "argc").is_some()
                    {
                        mods.insert(ml.clone());
                        break;
                    }
                } else if ghidra_admit(Some(own), entry).is_some() {
                    mods.insert(ml.clone());
                    break;
                }
            }
            let shape = fs(own, "wrapper_shape").unwrap_or("none");
            let call_targets: HashSet<i64> = farr(own, "call_targets")
                .iter()
                .filter_map(|v| v.as_i64())
                .collect();
            if parse_filed_argc(entry) == Some(0)
                && fi(own, "argc").is_none()
                && (shape == "none" || shape.is_empty())
                && !own.get("is_stub").map(|v| v.truthy()).unwrap_or(false)
                && !own.get("marshal_shape").map(|v| v.truthy()).unwrap_or(false)
                && call_targets.len() == 1
                && own.get("returns_value").map(|v| !matches!(v, Json::Null)).unwrap_or(false)
            {
                mods.insert(ml.clone());
                break;
            }
        }
    }
    mods
}

fn hex_digest(bytes: &[u8]) -> String {
    sha256(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Cache path keyed by module bytes AND derivation conditions.
/// Two derivations that could disagree (different tool build,
/// memory cap, timeout, selective name set, engine version)
/// must never share an entry; otherwise the result depends on
/// which condition happened to populate the cache first.
fn cache_path(
    cache_dir: Option<&Path>,
    tool: &str,
    pe_bytes: &[u8],
    condition: &str,
) -> Option<PathBuf> {
    let dir = cache_dir?;
    let digest = hex_digest(pe_bytes);
    let cond = &hex_digest(condition.as_bytes())[..16];
    Some(
        dir.join("decompiler-internal")
            .join(format!("{tool}-{CACHE_VERSION}-{digest}-{cond}.json")),
    )
}

/// Identity of the RetDec binary actually executed: path plus
/// a content digest, so a same-path replacement (different
/// build) does not silently reuse older derivations.
fn retdec_condition(binary: &str) -> String {
    let digest = std::fs::read(binary)
        .map(|bytes| hex_digest(&bytes))
        .unwrap_or_else(|_| "unreadable".to_string());
    format!(
        "binary={binary};binary_sha256={digest};max_memory={};timeout={}",
        retdec_max_memory(),
        RETDEC_TIMEOUT_SEC
    )
}

fn cache_read(path: &Option<PathBuf>) -> Option<Json> {
    let path = path.as_ref()?;
    let text = std::fs::read_to_string(path).ok()?;
    Json::parse(&text).ok()
}

fn cache_write(path: &Option<PathBuf>, record: &Json) {
    let path = match path {
        Some(p) => p,
        None => return,
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, record.to_sorted_compact()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> std::io::Result<TempDir> {
        let base = std::env::temp_dir();
        for i in 0..1000 {
            let dir = base.join(format!("{prefix}{}-{}", std::process::id(), i));
            if std::fs::create_dir(&dir).is_ok() {
                return Ok(TempDir(dir));
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "temp dir",
        ))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_with_timeout(
    mut cmd: Command,
    timeout_sec: u64,
) -> Result<(i32, String, String), String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    // Drain both pipes concurrently: RetDec logs far more
    // than the 64KiB pipe buffer, and reading only after exit
    // deadlocks the child on write until the timeout fires
    // (a subprocess blocked on its log pipe stalls the run
    // until the timeout fires).
    // Keep only a tail; callers use the last few hundred chars.
    fn drain<R: std::io::Read + Send + 'static>(
        mut pipe: R,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut tail: Vec<u8> = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        tail.extend_from_slice(&buf[..n]);
                        if tail.len() > 262_144 {
                            let cut = tail.len() - 131_072;
                            tail.drain(..cut);
                        }
                    }
                }
            }
            tail
        })
    }
    let out_thread = child.stdout.take().map(drain);
    let err_thread = child.stderr.take().map(drain);
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_thread
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let stderr = err_thread
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                return Ok((
                    status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&stdout).into_owned(),
                    String::from_utf8_lossy(&stderr).into_owned(),
                ));
            }
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "Command timed out after {timeout_sec} seconds"
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// `parse_retdec_ll`: (named funcs, unnamed by address).
pub fn parse_retdec_ll(text: &str) -> (HashMap<String, i64>, HashMap<u32, i64>) {
    let mut funcs: HashMap<String, i64> = HashMap::new();
    let mut unnamed: HashMap<u32, i64> = HashMap::new();
    let mut ambiguous_funcs: HashSet<String> = HashSet::new();
    let mut ambiguous_unnamed: HashSet<u32> = HashSet::new();
    for line in text.lines() {
        let rest = match line.strip_prefix("define ") {
            Some(r) => r,
            None => continue,
        };
        // define (internal |dso_local )?(\S+) @(\S+?)\((.*?)\)[^{]*\{
        let mut rest = rest;
        for prefix in ["internal ", "dso_local "] {
            if let Some(r) = rest.strip_prefix(prefix) {
                rest = r;
                break;
            }
        }
        let at = match rest.find('@') {
            Some(i) => i,
            None => continue,
        };
        // return type is a single \S+ token before @
        let ret = &rest[..at];
        if ret.trim().is_empty() || ret.trim().contains(char::is_whitespace) {
            continue;
        }
        let after = &rest[at + 1..];
        let open = match after.find('(') {
            Some(i) => i,
            None => continue,
        };
        let name = after[..open].trim_matches('"').to_string();
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let args_end = match after[open..].find(')') {
            Some(i) => open + i,
            None => continue,
        };
        let args = after[open + 1..args_end].trim();
        if !after[args_end..].contains('{') {
            continue;
        }
        let argc: i64 = if args.is_empty() || args == "void" {
            0
        } else {
            args.split(',')
                .filter(|a| !a.trim().is_empty() && !a.contains("..."))
                .count() as i64
        };
        // A duplicate define with a conflicting argc is
        // ambiguous: dropping it is order-independent, while
        // last-wins would make the derived value depend on
        // the order RetDec happened to emit definitions.
        if let Some(hex) = name.strip_prefix("function_") {
            if let Ok(addr) = u32::from_str_radix(hex, 16) {
                match unnamed.get(&addr) {
                    Some(&prev) if prev != argc => {
                        unnamed.remove(&addr);
                        ambiguous_unnamed.insert(addr);
                    }
                    _ if !ambiguous_unnamed.contains(&addr) => {
                        unnamed.insert(addr, argc);
                    }
                    _ => {}
                }
            }
        } else {
            match funcs.get(&name) {
                Some(&prev) if prev != argc => {
                    funcs.remove(&name);
                    ambiguous_funcs.insert(name);
                }
                _ if !ambiguous_funcs.contains(&name) => {
                    funcs.insert(name, argc);
                }
                _ => {}
            }
        }
    }
    (funcs, unnamed)
}

fn retdec_one(
    binary: &str,
    name: &str,
    pe_bytes: &[u8],
    timeout: u64,
    select_ranges: Option<&[(u32, u32)]>,
) -> Result<Json, String> {
    let pe = parse_pe(pe_bytes).map_err(|e| e.0)?;
    let td = TempDir::new("wince-retdec-").map_err(|e| e.to_string())?;
    let suffix = Path::new(name)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_else(|| ".dll".to_string());
    let pe_path = td.0.join(format!("module{suffix}"));
    std::fs::write(&pe_path, pe_bytes).map_err(|e| e.to_string())?;
    let outbase = td.0.join("out");
    let mut cmd = Command::new(binary);
    cmd.args([
        "-f",
        "json",
        "--cleanup",
        "--max-memory",
        &retdec_max_memory().to_string(),
        "-o",
        &format!("{}.c.json", outbase.display()),
    ]);
    if let Some(ranges) = select_ranges {
        let joined = ranges
            .iter()
            .map(|(a, b)| format!("{a:#x}-{b:#x}"))
            .collect::<Vec<_>>()
            .join(",");
        cmd.args(["--select-ranges", &joined, "--select-decode-only"]);
    }
    cmd.arg(&pe_path);
    let (code, stdout, stderr) = run_with_timeout(cmd, timeout)?;
    let ll = PathBuf::from(format!("{}.c.ll", outbase.display()));
    if !ll.is_file() {
        let combined = format!("{stdout}{stderr}");
        let tail: String = combined
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(format!("retdec exit {code}, no .c.ll: {tail:?}"));
    }
    let text = std::fs::read_to_string(&ll).unwrap_or_default();
    let (funcs, unnamed) = parse_retdec_ll(&text);
    let mut fields: Vec<(String, Json)> = Vec::new();
    for e in &pe.exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        if let Some(n) = &e.name {
            if let Some(argc) = funcs.get(n) {
                fields.push((key, Json::int(*argc)));
                continue;
            }
        }
        let va = pe.image_base.wrapping_add(e.rva & !1);
        if let Some(argc) = unnamed.get(&va) {
            fields.push((key, Json::int(*argc)));
        }
    }
    Ok(Json::Obj(fields))
}

fn select_ranges(pe_bytes: &[u8], names: &HashSet<String>) -> Vec<(u32, u32)> {
    let pe = match parse_pe(pe_bytes) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let pd = parse_pdata(&pe, pe_bytes);
    let mut ranges = Vec::new();
    for e in &pe.exports {
        if e.forwarder.is_some() {
            continue;
        }
        match &e.name {
            Some(n) if names.contains(n) => {}
            _ => continue,
        }
        let rva = e.rva & !1;
        let (mut end, _thumb) = pd.scan_bounds(rva, 0);
        if end == 0 || end <= rva {
            end = rva + 1024;
        }
        ranges.push((
            pe.image_base.wrapping_add(rva),
            pe.image_base.wrapping_add(end),
        ));
    }
    ranges
}

/// Returns (argc map, complete). `complete` is false when a
/// chunk failed and its exports are silently missing from the
/// map; such a partial result may be used but never cached,
/// because the missing part depends on transient failure.
fn retdec_selective(
    binary: &str,
    name: &str,
    pe_bytes: &[u8],
    timeout: u64,
    names: &[String],
) -> Result<(Json, bool), String> {
    let valid: HashSet<String> = names
        .iter()
        .filter(|n| {
            !n.is_empty()
                && n.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .cloned()
        .collect();
    let ranges = select_ranges(pe_bytes, &valid);
    let mut merged: Vec<(String, Json)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for chunk in ranges.chunks(RETDEC_SELECT_CHUNK) {
        match retdec_one(binary, name, pe_bytes, timeout, Some(chunk)) {
            Ok(map) => {
                for (k, v) in map.fields() {
                    match merged.iter_mut().find(|(mk, _)| mk == k) {
                        Some((_, mv)) => *mv = v.clone(),
                        None => merged.push((k.clone(), v.clone())),
                    }
                }
            }
            Err(e) => errors.push(e.chars().take(120).collect()),
        }
    }
    if merged.is_empty() && !errors.is_empty() {
        return Err(format!(
            "selective retdec failed ({} chunks): {}",
            errors.len(),
            errors[0]
        ));
    }
    Ok((Json::Obj(merged), errors.is_empty()))
}

fn summary_bump(summary: &mut Json, key: &str) {
    let cur = summary.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
    summary.set(key, Json::int(cur + 1));
}

fn summary_push(summary: &mut Json, key: &str, item: Json) {
    if let Some(Json::Arr(items)) = summary.get_mut(key) {
        items.push(item);
    }
}

#[allow(clippy::too_many_arguments)]
fn selective_cached(
    binary: &str,
    condition: &str,
    name: &str,
    pe_bytes: &[u8],
    timeout: u64,
    cache_dir: Option<&Path>,
    names: Option<&[String]>,
    summary: &mut Json,
    progress: &mut dyn FnMut(&str),
) -> Option<Json> {
    let names = names.filter(|n| !n.is_empty())?;
    // The selective result is a function of the requested name
    // set, so the set is part of the cache condition.
    let mut sorted_names: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
    sorted_names.sort_unstable();
    let condition = format!(
        "{condition};selective_names_sha256={}",
        hex_digest(sorted_names.join("\n").as_bytes())
    );
    let spath = cache_path(cache_dir, "retdec-selective-ranges", pe_bytes, &condition);
    if let Some(cached) = cache_read(&spath) {
        // A cached failure is never honoured: failure depends
        // on transient host state (memory pressure, timeout),
        // so it is retried instead of fixing the fallback.
        if cached.get("failed").is_none() {
            let argc = cached.get("argc").cloned().unwrap_or(obj(vec![]));
            summary_push(
                summary,
                "selective_fallback",
                obj(vec![
                    ("module", Json::str(&name.to_lowercase())),
                    ("exports", Json::int(argc.fields().len() as i64)),
                    ("cached", Json::Bool(true)),
                ]),
            );
            summary_bump(summary, "cached");
            return Some(argc);
        }
    }
    let t0 = Instant::now();
    match retdec_selective(binary, name, pe_bytes, timeout, names) {
        Err(e) => {
            let err200: String = e.chars().take(200).collect();
            summary_push(
                summary,
                "failed",
                obj(vec![
                    ("module", Json::str(&name.to_lowercase())),
                    ("error", Json::str(&err200)),
                    ("selective", Json::Bool(true)),
                ]),
            );
            progress(&format!(
                "retdec-internal: {name} selective fallback failed ({e})"
            ));
            None
        }
        Ok((argc, complete)) => {
            if complete {
                cache_write(
                    &spath,
                    &obj(vec![
                        ("module", Json::str(&name.to_lowercase())),
                        ("binary", Json::str(binary)),
                        ("condition", Json::str(&condition)),
                        ("argc", argc.clone()),
                    ]),
                );
            }
            let secs = (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            summary_push(
                summary,
                "selective_fallback",
                obj(vec![
                    ("module", Json::str(&name.to_lowercase())),
                    ("exports", Json::int(argc.fields().len() as i64)),
                    ("seconds", float_json(secs)),
                ]),
            );
            progress(&format!(
                "retdec-internal: {name} selective fallback {} exports ({:.1}s)",
                argc.fields().len(),
                t0.elapsed().as_secs_f64()
            ));
            Some(argc)
        }
    }
}

/// `derive_retdec_argc(modules, cache_dir, progress, ...)`.
/// modules: (name, pe bytes). Returns (argc_map, summary).
pub fn derive_retdec_argc(
    modules: &[(String, Vec<u8>)],
    cache_dir: Option<&Path>,
    select_names_by_module: &HashMap<String, Vec<String>>,
    progress: &mut dyn FnMut(&str),
) -> (Json, Json) {
    let binary = find_retdec();
    let mut summary = obj(vec![
        ("applied", Json::Bool(false)),
        ("source", Json::str("internal-execution")),
        ("modules", Json::int(0)),
        ("cached", Json::int(0)),
        ("failed", Json::Arr(vec![])),
        ("seconds", float_json(0.0)),
        ("selective_fallback", Json::Arr(vec![])),
    ]);
    let binary = match binary {
        Some(b) => b,
        None => {
            summary.set("reason", Json::str("binary-not-found"));
            return (obj(vec![]), summary);
        }
    };
    summary.set("binary", Json::str(&binary));
    let condition = retdec_condition(&binary);
    summary.set("cache_condition", Json::str(&condition));
    let t0 = Instant::now();
    let mut argc_fields: Vec<(String, Json)> = Vec::new();
    for (name, pe_bytes) in modules {
        let cpath = cache_path(cache_dir, "retdec", pe_bytes, &condition);
        if let Some(cached) = cache_read(&cpath) {
            // A cached failure is a miss, not a result: it is
            // retried under current host conditions.
            if cached.get("failed").is_none() {
                let argc = cached.get("argc").cloned().unwrap_or(obj(vec![]));
                argc_fields.push((name.to_lowercase(), argc));
                summary_bump(&mut summary, "cached");
                continue;
            }
        }
        let mt0 = Instant::now();
        match retdec_one(&binary, name, pe_bytes, RETDEC_TIMEOUT_SEC, None) {
            Err(e) => {
                // Not cached: a transient failure must not fix
                // this module to the selective fallback (or to
                // no evidence) for every later run.
                let err200: String = e.chars().take(200).collect();
                let sel = selective_cached(
                    &binary,
                    &condition,
                    name,
                    pe_bytes,
                    RETDEC_TIMEOUT_SEC,
                    cache_dir,
                    select_names_by_module.get(&name.to_lowercase()).map(|v| v.as_slice()),
                    &mut summary,
                    progress,
                );
                if let Some(sel) = sel {
                    argc_fields.push((name.to_lowercase(), sel));
                    continue;
                }
                let secs = (mt0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
                summary_push(
                    &mut summary,
                    "failed",
                    obj(vec![
                        ("module", Json::str(&name.to_lowercase())),
                        ("error", Json::str(&err200)),
                        ("seconds", float_json(secs)),
                    ]),
                );
                progress(&format!("retdec-internal: {name} failed ({e})"));
            }
            Ok(argc) => {
                cache_write(
                    &cpath,
                    &obj(vec![
                        ("module", Json::str(&name.to_lowercase())),
                        ("binary", Json::str(&binary)),
                        ("condition", Json::str(&condition)),
                        ("argc", argc.clone()),
                    ]),
                );
                progress(&format!(
                    "retdec-internal: {name} {} exports ({:.1}s)",
                    argc.fields().len(),
                    mt0.elapsed().as_secs_f64()
                ));
                argc_fields.push((name.to_lowercase(), argc));
            }
        }
    }
    let exports: i64 = argc_fields
        .iter()
        .map(|(_, v)| v.fields().len() as i64)
        .sum();
    summary.set("applied", Json::Bool(true));
    summary.set("modules", Json::int(argc_fields.len() as i64));
    summary.set("exports", Json::int(exports));
    summary.set(
        "seconds",
        float_json((t0.elapsed().as_secs_f64() * 10.0).round() / 10.0),
    );
    (Json::Obj(argc_fields), summary)
}

/// Distinct `param_N` tokens in a decompiled body: the targeted
/// `argc_used` definition for the in-process Rust decompiler.
#[cfg(feature = "ghidra-rust")]
fn param_used(body: &str) -> i64 {
    let mut seen: BTreeSet<i64> = BTreeSet::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i + 6 < bytes.len() {
        if &bytes[i..i + 6] == b"param_" {
            let mut j = i + 6;
            let mut n: i64 = 0;
            let mut any = false;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                n = n * 10 + (bytes[j] - b'0') as i64;
                any = true;
                j += 1;
            }
            if any
                && (j >= bytes.len()
                    || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_'))
            {
                seen.insert(n);
            }
            i = j.max(i + 6);
        } else {
            i += 1;
        }
    }
    seen.len() as i64
}

/// Targeted derivation with the pure-Rust ghidra-decompiler
/// crate (feature `ghidra-rust`, on by default; Apache-2.0,
/// see NOTICE), entirely in process.
/// Entries carry `argc_sig` 0 / `sig_source` DEFAULT (no
/// committed signature -- targeted decompilation only);
/// `body_size` is the .pdata function extent, as the crate API
/// does not expose a body address count.  Cache namespace
/// `ghidra-rust`.  Full-mode auto-analysis signatures are not
/// derived at all any more; the own-engine signature gate
/// covers their absence.
#[cfg(feature = "ghidra-rust")]
fn derive_ghidra_argc_rust(
    modules: &[(String, Vec<u8>)],
    cache_dir: Option<&Path>,
    progress: &mut dyn FnMut(&str),
) -> (Json, Json) {
    let t0 = Instant::now();
    let mut summary = obj(vec![
        ("applied", Json::Bool(false)),
        ("source", Json::str("internal-execution")),
        ("engine", Json::str("ghidra-decompiler-rust")),
        ("mode", Json::str("targeted")),
        ("modules", Json::int(0)),
        ("cached", Json::int(0)),
        ("failed", Json::Arr(vec![])),
        ("seconds", float_json(0.0)),
    ]);
    let mut argc_fields: Vec<(String, Json)> = Vec::new();
    for module in modules {
        let cpath = cache_path(
            cache_dir,
            "ghidra-rust",
            &module.1,
            GHIDRA_DERIVATION_VERSION,
        );
        if let Some(cached) = cache_read(&cpath) {
            let entries = cached.get("entries").cloned().unwrap_or(obj(vec![]));
            progress(&format!("ghidra-rust-internal: {} cached", module.0));
            argc_fields.push((module.0.to_lowercase(), entries));
            summary_bump(&mut summary, "cached");
            continue;
        }
        progress(&format!("ghidra-rust-internal: {} deriving", module.0));
        let entries = (|| -> Option<Json> {
            let pe = parse_pe(&module.1).ok()?;
            let pd = parse_pdata(&pe, &module.1);
            let mut program = ghidra_decompiler::program::Program::from_image(
                &module.0,
                module.1.clone(),
                Some("ARM:LE:32:v5t:default"),
            )
            .ok()?;
            let mut fields: Vec<(String, Json)> = Vec::new();
            for e in &pe.exports {
                if e.forwarder.is_some() {
                    continue;
                }
                let key = export_key(e);
                let rva = e.rva & !1;
                let va = pe.image_base.wrapping_add(rva) as u64;
                let (end, _thumb) = pd.scan_bounds(rva, 0);
                let body_size: i64 = if end > rva { (end - rva) as i64 } else { 0 };
                let mangled =
                    e.name.as_deref().map(|n| n.starts_with('?')).unwrap_or(false);
                let entry = match program.decompile(va) {
                    Ok(text) => {
                        let body = match text.find('{') {
                            Some(i) => &text[i..],
                            None => &text[..],
                        };
                        obj(vec![
                            ("argc_used", Json::int(param_used(body))),
                            ("argc_sig", Json::int(0)),
                            ("decompile_ok", Json::Bool(true)),
                            ("body_size", Json::int(body_size)),
                            ("mangled", Json::Bool(mangled)),
                            ("created", Json::Bool(true)),
                            ("sig_source", Json::str("DEFAULT")),
                            ("ghidra_mode", Json::str("targeted")),
                        ])
                    }
                    Err(_) => obj(vec![
                        ("argc_used", Json::Null),
                        ("argc_sig", Json::int(0)),
                        ("decompile_ok", Json::Bool(false)),
                        ("body_size", Json::int(body_size)),
                        ("mangled", Json::Bool(mangled)),
                        ("created", Json::Bool(true)),
                        ("sig_source", Json::str("DEFAULT")),
                        ("ghidra_mode", Json::str("targeted")),
                    ]),
                };
                fields.push((key, entry));
            }
            Some(Json::Obj(fields))
        })();
        match entries {
            Some(entries) => {
                cache_write(
                    &cpath,
                    &obj(vec![
                        ("module", Json::str(&module.0.to_lowercase())),
                        ("condition", Json::str(GHIDRA_DERIVATION_VERSION)),
                        ("entries", entries.clone()),
                    ]),
                );
                progress(&format!(
                    "ghidra-rust-internal: {} {} exports",
                    module.0,
                    entries.fields().len()
                ));
                argc_fields.push((module.0.to_lowercase(), entries));
            }
            None => summary_push(
                &mut summary,
                "failed",
                obj(vec![
                    ("module", Json::str(&module.0.to_lowercase())),
                    ("error", Json::str("rust decompiler failed")),
                ]),
            ),
        }
    }
    let exports: i64 = argc_fields
        .iter()
        .map(|(_, v)| v.fields().len() as i64)
        .sum();
    summary.set("applied", Json::Bool(true));
    summary.set("modules", Json::int(argc_fields.len() as i64));
    summary.set("exports", Json::int(exports));
    summary.set(
        "seconds",
        float_json((t0.elapsed().as_secs_f64() * 10.0).round() / 10.0),
    );
    (Json::Obj(argc_fields), summary)
}

/// Targeted decompiler derivation, in-process only.  With the
/// `ghidra-rust` feature (default) this is
/// `derive_ghidra_argc_rust`; without it the lane is inert and
/// the summary says so -- there is no Java fallback.
pub fn derive_ghidra_argc(
    modules: &[(String, Vec<u8>)],
    cache_dir: Option<&Path>,
    progress: &mut dyn FnMut(&str),
) -> (Json, Json) {
    #[cfg(feature = "ghidra-rust")]
    {
        derive_ghidra_argc_rust(modules, cache_dir, progress)
    }
    #[cfg(not(feature = "ghidra-rust"))]
    {
        let _ = (modules, cache_dir, progress);
        (
            obj(vec![]),
            obj(vec![
                ("applied", Json::Bool(false)),
                ("source", Json::str("internal-execution")),
                ("engine", Json::str("ghidra-decompiler-rust")),
                ("mode", Json::str("targeted")),
                ("modules", Json::int(0)),
                ("cached", Json::int(0)),
                ("failed", Json::Arr(vec![])),
                ("seconds", float_json(0.0)),
                ("reason", Json::str("ghidra-rust-feature-disabled")),
            ]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_path_depends_on_condition() {
        let dir = Path::new("/tmp/cache");
        let a = cache_path(Some(dir), "retdec", b"pe", "max_memory=1").unwrap();
        let b = cache_path(Some(dir), "retdec", b"pe", "max_memory=2").unwrap();
        let c = cache_path(Some(dir), "retdec", b"pe", "max_memory=1").unwrap();
        assert_ne!(a, b);
        assert_eq!(a, c);
        assert!(a.to_string_lossy().contains("-v2-"));
    }

    #[test]
    fn conflicting_duplicate_defines_are_dropped_order_independently() {
        let ll1 = "define i32 @Foo(i32 %a) {\n}\ndefine i32 @Foo() {\n}\ndefine i32 @Bar(i32 %a) {\n}\n";
        let ll2 = "define i32 @Foo() {\n}\ndefine i32 @Foo(i32 %a) {\n}\ndefine i32 @Bar(i32 %a) {\n}\n";
        let (f1, _) = parse_retdec_ll(ll1);
        let (f2, _) = parse_retdec_ll(ll2);
        assert!(!f1.contains_key("Foo"));
        assert!(!f2.contains_key("Foo"));
        assert_eq!(f1.get("Bar"), Some(&1));
        assert_eq!(f2.get("Bar"), Some(&1));
        // Agreeing duplicates keep the value.
        let ll3 = "define i32 @Foo(i32 %a) {\n}\ndefine i32 @Foo(i32 %b) {\n}\n";
        let (f3, _) = parse_retdec_ll(ll3);
        assert_eq!(f3.get("Foo"), Some(&1));
    }
}
