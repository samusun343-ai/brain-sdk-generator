//! Provenance classification: Rust port of `extract/model.py` (the
//! parts generate/provenance use) and `extract/provenance.py`.
//!
//! A file/module is SHIPPED only when it is in the firmware image
//! file table (ROM TOC); registry install records and user/runtime
//! path areas classify the rest, and anything undecidable stays
//! UNKNOWN.  Only SHIPPED modules enter the kit.

use crate::model::Json;
use std::collections::{HashMap, HashSet};

pub const TOOL_VERSION: &str = "wince-analyzer 1.0";

const USER_AREAS: &[&str] = &[
    "program files",
    "my documents",
    "documents and settings",
    "profiles",
    "storage card",
];
const RUNTIME_AREAS: &[&str] = &["temp", "application data"];
const FLASH_SYSTEM_FOLDERS: &[&str] = &["platform"];
const FLASH_CUSTOMER_FOLDERS: &[&str] = &["application"];
const REGISTRY_APPS_PREFIX: &str = "hklm\\software\\apps";
const REGISTRY_UNINSTALL_PREFIX: &str =
    "hklm\\software\\microsoft\\windows\\currentversion\\uninstall";
const INSTALL_DIR_VALUES: &[&str] = &["installdir", "installpath", "path"];
const UNINSTALL_DIR_VALUES: &[&str] = &["installlocation", "installdir"];
const CAB_SOURCE_VALUES: &[&str] =
    &["cab", "cabfile", "sourcecab", "installsource"];

pub fn normalize_ce_path(path: &str) -> String {
    let replaced = path.replace('/', "\\");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_backslash = false;
    for c in replaced.chars() {
        if c == '\\' {
            if prev_backslash {
                continue;
            }
            prev_backslash = true;
        } else {
            prev_backslash = false;
        }
        out.push(c);
    }
    out.to_lowercase()
}

pub fn ce_basename(path: &str) -> String {
    normalize_ce_path(path)
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Naive datetime (the Python code compares naive datetimes; the
/// build date has its tzinfo stripped before comparison).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub micro: u32,
}

impl DateTime {
    pub fn date_iso(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Python `datetime.isoformat()` for a naive datetime.
    pub fn isoformat(&self) -> String {
        if self.micro != 0 {
            format!(
                "{}T{:02}:{:02}:{:02}.{:06}",
                self.date_iso(),
                self.hour,
                self.minute,
                self.second,
                self.micro
            )
        } else {
            format!(
                "{}T{:02}:{:02}:{:02}",
                self.date_iso(),
                self.hour,
                self.minute,
                self.second
            )
        }
    }

    pub fn from_unix_micros(micros: i64) -> Option<DateTime> {
        let secs = micros.div_euclid(1_000_000);
        let micro = micros.rem_euclid(1_000_000) as u32;
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400);
        // Civil-from-days (Howard Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        if !(1..=9999).contains(&year) {
            return None;
        }
        Some(DateTime {
            year,
            month: m as u32,
            day: d as u32,
            hour: (tod / 3600) as u32,
            minute: ((tod % 3600) / 60) as u32,
            second: (tod % 60) as u32,
            micro,
        })
    }

    /// Python `datetime.fromisoformat` (the shapes a FAT inventory
    /// carries: `YYYY-MM-DD[THH:MM[:SS[.ffffff]]]`).
    pub fn from_isoformat(s: &str) -> Option<DateTime> {
        let s = s.trim();
        let (date, time) = match s.split_once(['T', ' ']) {
            Some((d, t)) => (d, Some(t)),
            None => (s, None),
        };
        let mut dp = date.split('-');
        let year: i64 = dp.next()?.parse().ok()?;
        let month: u32 = dp.next()?.parse().ok()?;
        let day: u32 = dp.next()?.parse().ok()?;
        if dp.next().is_some() {
            return None;
        }
        let (mut hour, mut minute, mut second, mut micro) = (0, 0, 0, 0);
        if let Some(time) = time {
            // Drop a trailing UTC offset / Z; inventories are naive.
            let time = time
                .strip_suffix('Z')
                .unwrap_or(time);
            let time = match time.rfind(['+', '-']) {
                Some(i) if i > 0 => &time[..i],
                _ => time,
            };
            let mut tp = time.split(':');
            hour = tp.next()?.parse().ok()?;
            minute = tp.next().unwrap_or("0").parse().ok()?;
            if let Some(sec) = tp.next() {
                let (sec, frac) = match sec.split_once('.') {
                    Some((a, b)) => (a, Some(b)),
                    None => (sec, None),
                };
                second = sec.parse().ok()?;
                if let Some(frac) = frac {
                    let mut digits = frac.to_string();
                    while digits.len() < 6 {
                        digits.push('0');
                    }
                    micro = digits[..6].parse().ok()?;
                }
            }
        }
        Some(DateTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            micro,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceClass {
    Shipped,
    ShippedContent,
    UserAdded,
    RuntimeGenerated,
    Unknown,
}

impl ProvenanceClass {
    pub fn value(&self) -> &'static str {
        match self {
            ProvenanceClass::Shipped => "SHIPPED",
            ProvenanceClass::ShippedContent => "SHIPPED_CONTENT",
            ProvenanceClass::UserAdded => "USER_ADDED",
            ProvenanceClass::RuntimeGenerated => "RUNTIME_GENERATED",
            ProvenanceClass::Unknown => "UNKNOWN",
        }
    }
    fn count_key(&self) -> &'static str {
        match self {
            ProvenanceClass::Shipped => "shipped",
            ProvenanceClass::UserAdded => "user_added",
            ProvenanceClass::RuntimeGenerated => "runtime_generated",
            ProvenanceClass::Unknown => "unknown",
            ProvenanceClass::ShippedContent => "shipped_content",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ImageFile {
    pub path: String,
    pub size: i64,
    pub sha256: Option<String>,
    pub crc32: Option<i64>,
    pub source: String,
    pub partition: i64,
    pub created: Option<DateTime>,
    pub accessed: Option<DateTime>,
    pub modified: Option<DateTime>,
    pub attributes: i64,
    pub is_dir: bool,
}

impl ImageFile {
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or(&self.path)
    }
}

#[derive(Debug, Clone)]
pub struct ImageFileTableEntry {
    pub path: String,
    pub size: Option<i64>,
    pub sha256: Option<String>,
    pub source_kind: String,
}

impl ImageFileTableEntry {
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or(&self.path)
    }
}

#[derive(Debug, Clone)]
pub struct InMemoryImageFileTable {
    kind: String,
    entries: Vec<ImageFileTableEntry>,
    by_path: HashMap<String, Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
}

impl InMemoryImageFileTable {
    pub fn new(
        entries: Vec<ImageFileTableEntry>,
        source_kind: &str,
    ) -> Self {
        let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            by_path
                .entry(normalize_ce_path(&e.path))
                .or_default()
                .push(i);
            by_name.entry(ce_basename(&e.path)).or_default().push(i);
        }
        InMemoryImageFileTable {
            kind: source_kind.to_string(),
            entries,
            by_path,
            by_name,
        }
    }

    pub fn source_kind(&self) -> &str {
        &self.kind
    }

    pub fn entries(&self) -> &[ImageFileTableEntry] {
        &self.entries
    }

    /// Indices into `entries()` (Python returns the entry objects).
    pub fn find(&self, path: &str) -> Vec<usize> {
        if let Some(hits) = self.by_path.get(&normalize_ce_path(path)) {
            if !hits.is_empty() {
                return hits.clone();
            }
        }
        self.by_name
            .get(&ce_basename(path))
            .cloned()
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct ModelModule {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub sha256: Option<String>,
    pub exports: i64,
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct RegistryValue {
    pub name: String,
    pub value: Json,
    pub type_name: String,
}

impl Default for RegistryValue {
    fn default() -> Self {
        RegistryValue {
            name: String::new(),
            value: Json::Null,
            type_name: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RegistryKey {
    pub path: String,
    pub values: Vec<RegistryValue>,
    pub subkeys: Vec<RegistryKey>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryInstallRecord {
    pub app_name: String,
    pub hive_key: String,
    pub install_path: Option<String>,
    pub kind: String,
}

fn first_component(path: &str) -> String {
    let norm = normalize_ce_path(path);
    let norm = norm.trim_start_matches('\\');
    if norm.is_empty() {
        String::new()
    } else {
        norm.split('\\').next().unwrap_or("").to_string()
    }
}

fn timestamp_tag(
    modified: Option<DateTime>,
    image_build_date: Option<DateTime>,
) -> Option<String> {
    let (modified, build) = (modified?, image_build_date?);
    let rel = if modified > build { ">" } else { "<=" };
    Some(format!(
        "timestamp:{}{}image-{}",
        modified.date_iso(),
        rel,
        build.date_iso()
    ))
}

#[derive(Debug, Clone)]
pub struct ProvenanceDecision {
    pub path: String,
    pub classification: ProvenanceClass,
    pub evidence: Vec<String>,
    pub in_kit: bool,
    pub reason: String,
    pub match_strength: String,
}

impl ProvenanceDecision {
    fn new(
        path: &str,
        classification: ProvenanceClass,
        evidence: Vec<String>,
        reason: String,
        match_strength: &str,
    ) -> Self {
        let reason = if reason.is_empty() {
            match classification {
                ProvenanceClass::Shipped => {
                    "in firmware image file table".into()
                }
                ProvenanceClass::ShippedContent => "shipped content data (dictionary/book file), not code; out of scope for SDK generation".into(),
                ProvenanceClass::UserAdded => {
                    "not in image table; user-added evidence".into()
                }
                ProvenanceClass::RuntimeGenerated => {
                    "not in image table; runtime-generated evidence".into()
                }
                ProvenanceClass::Unknown => {
                    "not in image table; insufficient evidence to decide"
                        .into()
                }
            }
        } else {
            reason
        };
        ProvenanceDecision {
            path: path.to_string(),
            classification,
            evidence,
            in_kit: classification == ProvenanceClass::Shipped,
            reason,
            match_strength: match_strength.to_string(),
        }
    }
}

/// Returns `(entry index, strength)`.
fn match_image_table(
    file: &ImageFile,
    table: Option<&InMemoryImageFileTable>,
) -> (Option<usize>, &'static str) {
    let table = match table {
        Some(t) => t,
        None => return (None, "none"),
    };
    for idx in table.find(&file.path) {
        let entry = &table.entries()[idx];
        if let (Some(esha), Some(fsha)) = (&entry.sha256, &file.sha256) {
            if !esha.is_empty() && !fsha.is_empty() {
                if esha.to_lowercase() != fsha.to_lowercase() {
                    continue;
                }
                return (Some(idx), "hash");
            }
        }
        if let Some(esize) = entry.size {
            if esize != file.size {
                continue;
            }
            return (Some(idx), "name-size");
        }
        return (Some(idx), "name");
    }
    (None, "none")
}

fn registry_match<'a>(
    file: &ImageFile,
    records: &'a [RegistryInstallRecord],
) -> Option<&'a RegistryInstallRecord> {
    let fpath = normalize_ce_path(&file.path);
    let fname = ce_basename(&file.path);
    for rec in records {
        let mut candidates = vec![normalize_ce_path(&rec.app_name)];
        if let Some(ip) = &rec.install_path {
            if !ip.is_empty() {
                candidates.push(normalize_ce_path(ip));
            }
        }
        for cand in candidates {
            if cand == fpath || ce_basename(&cand) == fname {
                return Some(rec);
            }
            if fpath.starts_with(&format!("{}\\", cand.trim_end_matches('\\')))
            {
                return Some(rec);
            }
        }
    }
    None
}

fn string_value(key: &RegistryKey, names: &[&str]) -> Option<String> {
    for v in &key.values {
        if names.iter().any(|n| *n == v.name.to_lowercase()) {
            if let Json::Str(s) = &v.value {
                return Some(s.clone());
            }
        }
    }
    None
}

pub fn records_from_registry(
    root_keys: &[RegistryKey],
) -> Vec<RegistryInstallRecord> {
    let mut records = Vec::new();
    let mut stack: Vec<&RegistryKey> = root_keys.iter().collect();
    while let Some(key) = stack.pop() {
        stack.extend(key.subkeys.iter());
        let norm = normalize_ce_path(&key.path);
        let parts: Vec<&str> =
            norm.split('\\').filter(|p| !p.is_empty()).collect();
        let app_name = if key.path.contains('\\') {
            key.path.rsplit('\\').next().unwrap_or(&key.path)
        } else {
            &key.path
        }
        .to_string();
        if parts.len() == 4
            && norm.starts_with(&format!("{REGISTRY_APPS_PREFIX}\\"))
        {
            let install_path = string_value(key, INSTALL_DIR_VALUES);
            let kind = if string_value(key, CAB_SOURCE_VALUES).is_some() {
                "cab"
            } else {
                "apps"
            };
            records.push(RegistryInstallRecord {
                app_name,
                hive_key: key.path.clone(),
                install_path,
                kind: kind.into(),
            });
        } else if parts.len() == 7
            && norm.starts_with(&format!("{REGISTRY_UNINSTALL_PREFIX}\\"))
        {
            let install_path = string_value(key, UNINSTALL_DIR_VALUES);
            records.push(RegistryInstallRecord {
                app_name,
                hive_key: key.path.clone(),
                install_path,
                kind: "uninstall".into(),
            });
        }
    }
    records
}

#[allow(clippy::too_many_arguments)]
pub fn classify_file(
    file: &ImageFile,
    image_table: Option<&InMemoryImageFileTable>,
    registry_records: &[RegistryInstallRecord],
    image_build_date: Option<DateTime>,
    verified_no_pe_header: Option<&HashSet<String>>,
    content_data_extensions: &HashSet<String>,
    mixed_areas: &HashSet<String>,
) -> ProvenanceDecision {
    let mut evidence: Vec<String> = Vec::new();
    let ts_tag = timestamp_tag(file.modified, image_build_date);
    let (entry, strength) = match_image_table(file, image_table);
    if entry.is_some() {
        let kind = image_table
            .map(|t| t.source_kind().to_string())
            .unwrap_or_else(|| "ROM-TOC".into());
        evidence.push(format!("image-table:{kind}:{strength}"));
        evidence.push("fs-vs-image:present".into());
        if let Some(ts) = &ts_tag {
            evidence.push(ts.clone());
        }
        return ProvenanceDecision::new(
            &file.path,
            ProvenanceClass::Shipped,
            evidence,
            format!(
                "in firmware image file table ({kind}, {strength} match)"
            ),
            strength,
        );
    }
    if image_table.is_some() {
        evidence.push("fs-vs-image:absent".into());
    } else {
        evidence.push("fs-vs-image:no-image-table".into());
    }
    if let Some(rec) = registry_match(file, registry_records) {
        evidence.push(format!("registry:{}", rec.hive_key));
        if rec.kind == "cab" {
            evidence.push("registry:cab-install".into());
        } else if rec.kind == "uninstall" {
            evidence.push("registry:uninstall-entry".into());
        }
        if let Some(ts) = &ts_tag {
            evidence.push(ts.clone());
        }
        return ProvenanceDecision::new(
            &file.path,
            ProvenanceClass::UserAdded,
            evidence,
            format!("named by registry install record {}", rec.hive_key),
            "none",
        );
    }
    let area = first_component(&file.path);
    if USER_AREAS.contains(&area.as_str())
        || FLASH_CUSTOMER_FOLDERS.contains(&area.as_str())
    {
        if FLASH_CUSTOMER_FOLDERS.contains(&area.as_str()) {
            evidence.push("flash-folder:application-customer".into());
        } else {
            evidence.push("path:user-area".into());
        }
        if let Some(ts) = &ts_tag {
            evidence.push(ts.clone());
        }
        return ProvenanceDecision::new(
            &file.path,
            ProvenanceClass::UserAdded,
            evidence,
            format!("not in image table; under user area \\{area}"),
            "none",
        );
    }
    if RUNTIME_AREAS.contains(&area.as_str()) {
        evidence.push("path:runtime-area".into());
        if let Some(ts) = &ts_tag {
            evidence.push(ts.clone());
        }
        return ProvenanceDecision::new(
            &file.path,
            ProvenanceClass::RuntimeGenerated,
            evidence,
            format!("not in image table; under runtime area \\{area}"),
            "none",
        );
    }
    if FLASH_SYSTEM_FOLDERS.contains(&area.as_str()) {
        evidence.push("flash-folder:platform-system".into());
    }
    let base = ce_basename(&file.path);
    let ext = if base.contains('.') {
        base.rsplit('.').next().unwrap_or("").to_lowercase()
    } else {
        String::new()
    };
    if content_data_extensions.contains(&format!(".{ext}")) {
        let norm = normalize_ce_path(&file.path);
        if let Some(verified) = verified_no_pe_header {
            if verified.contains(&norm) {
                let parent = if file.path[1.min(file.path.len())..]
                    .contains('\\')
                {
                    file.path
                        .rsplit_once('\\')
                        .map(|(p, _)| p.to_string())
                        .unwrap_or_else(|| "\\".into())
                } else {
                    "\\".into()
                };
                let folder = if parent.is_empty() || parent == "\\" {
                    "root".to_string()
                } else {
                    parent
                        .rsplit('\\')
                        .next()
                        .unwrap_or("root")
                        .to_string()
                };
                evidence.push(format!("content:ext-{ext}"));
                evidence.push("content:no-pe-header".into());
                evidence.push("content:in-factory-image".into());
                evidence.push(format!("content:folder-{folder}"));
                if let Some(ts) = &ts_tag {
                    evidence.push(ts.clone());
                }
                return ProvenanceDecision::new(
                    &file.path,
                    ProvenanceClass::ShippedContent,
                    evidence,
                    "shipped content data (dictionary/book file), not code; out of scope for SDK generation".into(),
                    "none",
                );
            }
        }
        evidence.push(format!("content:ext-{ext}-header-not-verified"));
    }
    if mixed_areas.contains(&area) {
        evidence.push(format!("{area}:mixed-path-not-decisive"));
    }
    if let Some(ts) = &ts_tag {
        evidence.push(ts.clone());
    }
    let reason = if mixed_areas.contains(&area) {
        "not in image table; path alone cannot decide (mixed area)"
    } else {
        "not in image table; insufficient evidence to decide"
    };
    ProvenanceDecision::new(
        &file.path,
        ProvenanceClass::Unknown,
        evidence,
        reason.into(),
        "none",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn classify_module(
    module: &ModelModule,
    image_table: Option<&InMemoryImageFileTable>,
    registry_records: &[RegistryInstallRecord],
    image_build_date: Option<DateTime>,
    verified_no_pe_header: Option<&HashSet<String>>,
    content_data_extensions: &HashSet<String>,
    mixed_areas: &HashSet<String>,
) -> ProvenanceDecision {
    let file = ImageFile {
        path: module.path.clone(),
        size: module.size,
        sha256: module.sha256.clone(),
        source: module.source.clone(),
        partition: -1,
        ..Default::default()
    };
    classify_file(
        &file,
        image_table,
        registry_records,
        image_build_date,
        verified_no_pe_header,
        content_data_extensions,
        mixed_areas,
    )
}

fn derive_mixed_areas(modules: &[ModelModule]) -> HashSet<String> {
    modules
        .iter()
        .filter(|m| m.source == "nand-fat")
        .map(|m| first_component(&m.path))
        .filter(|a| !a.is_empty())
        .collect()
}

fn opt_str(v: &Option<String>) -> Json {
    match v {
        Some(s) => Json::Str(s.clone()),
        None => Json::Null,
    }
}

fn opt_int(v: Option<i64>) -> Json {
    match v {
        Some(n) => Json::int(n),
        None => Json::Null,
    }
}

fn str_arr(items: &[String]) -> Json {
    Json::Arr(items.iter().map(|s| Json::Str(s.clone())).collect())
}

#[allow(clippy::too_many_arguments)]
pub fn build_provenance_map(
    files: &[ImageFile],
    modules: &[ModelModule],
    image_table: Option<&InMemoryImageFileTable>,
    registry_records: &[RegistryInstallRecord],
    image_info: Option<Json>,
    image_build_date: Option<DateTime>,
    verified_no_pe_header: Option<&HashSet<String>>,
    registry_status: Option<Json>,
    content_data_extensions: &HashSet<String>,
    mixed_areas: Option<&HashSet<String>>,
) -> Json {
    let derived;
    let mixed_areas = match mixed_areas {
        Some(m) => m,
        None => {
            derived = derive_mixed_areas(modules);
            &derived
        }
    };
    let mut file_rows: Vec<Json> = Vec::new();
    let mut module_rows: Vec<Json> = Vec::new();
    let mut excluded: Vec<Json> = Vec::new();
    // Python dict order: shipped, user_added, runtime_generated,
    // unknown, excluded, shipped_content.
    let mut counts: Vec<(String, i64)> = [
        "shipped",
        "user_added",
        "runtime_generated",
        "unknown",
        "excluded",
        "shipped_content",
    ]
    .iter()
    .map(|k| (k.to_string(), 0))
    .collect();
    let bump = |counts: &mut Vec<(String, i64)>, key: &str, delta: i64| {
        if let Some((_, v)) = counts.iter_mut().find(|(k, _)| k == key) {
            *v += delta;
        }
    };
    let mut matched_table_ids: HashSet<usize> = HashSet::new();
    let mut platform_files = 0i64;
    let mut application_files = 0i64;

    for f in files {
        let dec = classify_file(
            f,
            image_table,
            registry_records,
            image_build_date,
            verified_no_pe_header,
            content_data_extensions,
            mixed_areas,
        );
        bump(&mut counts, dec.classification.count_key(), 1);
        let area = first_component(&f.path);
        if FLASH_SYSTEM_FOLDERS.contains(&area.as_str()) {
            platform_files += 1;
        }
        if FLASH_CUSTOMER_FOLDERS.contains(&area.as_str()) {
            application_files += 1;
        }
        if image_table.is_some() {
            let (entry, _) = match_image_table(f, image_table);
            if let Some(idx) = entry {
                matched_table_ids.insert(idx);
            }
        }
        file_rows.push(Json::Obj(vec![
            ("path".into(), Json::Str(f.path.clone())),
            ("size".into(), Json::int(f.size)),
            ("sha256".into(), opt_str(&f.sha256)),
            ("class".into(), Json::str(dec.classification.value())),
            ("evidence".into(), str_arr(&dec.evidence)),
            ("in_kit".into(), Json::Bool(dec.in_kit)),
        ]));
        if !dec.in_kit {
            bump(&mut counts, "excluded", 1);
            excluded.push(Json::Obj(vec![
                ("path".into(), Json::Str(f.path.clone())),
                ("class".into(), Json::str(dec.classification.value())),
                ("reason".into(), Json::Str(dec.reason.clone())),
                ("evidence".into(), str_arr(&dec.evidence)),
            ]));
        }
    }
    if let Some(table) = image_table {
        for (idx, entry) in table.entries().iter().enumerate() {
            if matched_table_ids.contains(&idx) {
                continue;
            }
            bump(&mut counts, "shipped", 1);
            file_rows.push(Json::Obj(vec![
                ("path".into(), Json::Str(entry.path.clone())),
                ("size".into(), opt_int(entry.size)),
                ("sha256".into(), opt_str(&entry.sha256)),
                ("class".into(), Json::str("SHIPPED")),
                (
                    "evidence".into(),
                    Json::Arr(vec![
                        Json::Str(format!(
                            "image-table:{}",
                            table.source_kind()
                        )),
                        Json::str("fs-vs-image:rom-only"),
                    ]),
                ),
                ("in_kit".into(), Json::Bool(true)),
            ]));
        }
    }
    for m in modules {
        let dec = classify_module(
            m,
            image_table,
            registry_records,
            image_build_date,
            verified_no_pe_header,
            content_data_extensions,
            mixed_areas,
        );
        let mut row = vec![
            ("name".into(), Json::Str(m.name.clone())),
            ("path".into(), Json::Str(m.path.clone())),
            ("class".into(), Json::str(dec.classification.value())),
            ("exports".into(), Json::int(m.exports)),
            ("evidence".into(), str_arr(&dec.evidence)),
            ("in_kit".into(), Json::Bool(dec.in_kit)),
        ];
        if m.source == "rom-toc" || m.source == "rom-file" {
            row.push(("add_on".into(), Json::str("base-os")));
        }
        module_rows.push(Json::Obj(row));
        if !dec.in_kit {
            bump(&mut counts, "excluded", 1);
            excluded.push(Json::Obj(vec![
                ("path".into(), Json::Str(m.path.clone())),
                ("class".into(), Json::str(dec.classification.value())),
                ("reason".into(), Json::Str(dec.reason.clone())),
                ("evidence".into(), str_arr(&dec.evidence)),
            ]));
        }
    }
    let registry_status = match registry_status {
        None => Json::Obj(vec![
            ("status".into(), Json::str("not-run")),
            ("hives_found".into(), Json::int(0)),
            ("keys".into(), Json::int(0)),
            ("values".into(), Json::int(0)),
            ("records".into(), Json::int(registry_records.len() as i64)),
            (
                "detail".into(),
                Json::str("no registry hive search was run by the caller; install-record checks did not run"),
            ),
        ]),
        Some(mut status) => {
            if status.get("records").is_none() {
                status.set(
                    "records",
                    Json::int(registry_records.len() as i64),
                );
            }
            status
        }
    };
    let shipped_content = counts
        .iter()
        .find(|(k, _)| k == "shipped_content")
        .map(|(_, v)| *v)
        .unwrap_or(0);
    let mut extensions: Vec<String> =
        content_data_extensions.iter().cloned().collect();
    extensions.sort();
    let checks = Json::Obj(vec![
        ("registry".into(), registry_status),
        (
            "flash_folders".into(),
            Json::Obj(vec![
                ("status".into(), Json::str("active")),
                ("platform_files".into(), Json::int(platform_files)),
                ("application_files".into(), Json::int(application_files)),
                (
                    "detail".into(),
                    Json::Str(format!(
                        "{platform_files} file(s) under a \\Platform (system) folder, {application_files} under a \\Application (customer) folder; the check runs on every inventoried file"
                    )),
                ),
            ]),
        ),
        (
            "content_data".into(),
            Json::Obj(vec![
                (
                    "status".into(),
                    Json::str(if verified_no_pe_header.is_some() {
                        "active"
                    } else {
                        "dormant"
                    }),
                ),
                ("extensions".into(), str_arr(&extensions)),
                (
                    "verified_no_pe_header".into(),
                    Json::int(
                        verified_no_pe_header
                            .map(|s| s.len() as i64)
                            .unwrap_or(0),
                    ),
                ),
                ("shipped_content".into(), Json::int(shipped_content)),
                (
                    "detail".into(),
                    Json::Str(if verified_no_pe_header.is_some() {
                        format!(
                            "{shipped_content} file(s) classified SHIPPED_CONTENT (dictionary/book data, no PE header, out of scope for SDK generation)"
                        )
                    } else {
                        "no PE-header verification ran, so the content-data rule stayed off and content-data candidates stay UNKNOWN".into()
                    }),
                ),
            ]),
        ),
    ]);
    Json::Obj(vec![
        ("tool".into(), Json::str(TOOL_VERSION)),
        (
            "image".into(),
            image_info.unwrap_or_else(|| Json::Obj(Vec::new())),
        ),
        ("files".into(), Json::Arr(file_rows)),
        ("modules".into(), Json::Arr(module_rows)),
        ("excluded".into(), Json::Arr(excluded)),
        (
            "counts".into(),
            Json::Obj(
                counts
                    .into_iter()
                    .map(|(k, v)| (k, Json::int(v)))
                    .collect(),
            ),
        ),
        ("checks".into(), checks),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_roundtrip() {
        let dt = DateTime::from_unix_micros(1_700_000_000_123_456).unwrap();
        assert_eq!(dt.isoformat(), "2023-11-14T22:13:20.123456");
        assert_eq!(
            DateTime::from_isoformat("2023-11-14T22:13:20.123456"),
            Some(dt)
        );
    }

    #[test]
    fn shipped_via_table() {
        let table = InMemoryImageFileTable::new(
            vec![ImageFileTableEntry {
                path: "\\Windows\\coredll.dll".into(),
                size: Some(10),
                sha256: Some("ab".into()),
                source_kind: "ROM-TOC".into(),
            }],
            "ROM-TOC",
        );
        let file = ImageFile {
            path: "\\Windows\\coredll.dll".into(),
            size: 10,
            sha256: Some("AB".into()),
            partition: -1,
            ..Default::default()
        };
        let dec = classify_file(
            &file,
            Some(&table),
            &[],
            None,
            None,
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(dec.classification, ProvenanceClass::Shipped);
        assert!(dec.in_kit);
    }
}
