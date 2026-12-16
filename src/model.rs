//! Inference result model: the typed form every adoption layer
//! mutates, plus a dependency-free JSON value for the
//! `inference.json` / `*-changes.json` boundary.
//!
//! A result set is module name -> export key -> [`Entry`], in
//! insertion order (the Python dict order). An entry's core fields
//! are `prototype`, `sig_confidence` (tier: high/medium/low/none),
//! `sig_evidence` (tag list) and `sig_source`; layers may attach
//! extra fields (`sig_tags`, `export_kind`, `data_declaration`,
//! ...), which are preserved verbatim in field order.

use std::collections::HashMap;

// ---------------------------------------------------------------------------
// JSON value (order-preserving objects, raw number text)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn parse(text: &str) -> Result<Json, String> {
        let bytes = text.as_bytes();
        let mut pos = 0usize;
        let v = parse_value(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err(format!("trailing bytes at {pos}"));
        }
        Ok(v)
    }

    pub fn to_compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }


    /// Python `json.dumps(obj, sort_keys=True)` (compact separators
    /// differ; cache files only need parse-equivalence).
    pub fn to_sorted_compact(&self) -> String {
        let mut out = String::new();
        self.write_sorted(&mut out);
        out
    }

    fn write_sorted(&self, out: &mut String) {
        match self {
            Json::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_sorted(out);
                }
                out.push(']');
            }
            Json::Obj(fields) => {
                let mut sorted: Vec<&(String, Json)> = fields.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (k, v)) in sorted.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&crate::json::esc(k));
                    out.push(':');
                    v.write_sorted(out);
                }
                out.push('}');
            }
            _ => self.write(out),
        }
    }

    /// Python `json.dump(obj, indent=1, sort_keys=..., ensure_ascii=...)`.
    pub fn to_pretty(&self, sort_keys: bool, ensure_ascii: bool) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0, sort_keys, ensure_ascii);
        out
    }

    fn write_pretty(&self, out: &mut String, level: usize, sort_keys: bool, ensure_ascii: bool) {
        match self {
            Json::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&" ".repeat(level + 1));
                    v.write_pretty(out, level + 1, sort_keys, ensure_ascii);
                }
                out.push('\n');
                out.push_str(&" ".repeat(level));
                out.push(']');
            }
            Json::Obj(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                let mut ordered: Vec<&(String, Json)> = fields.iter().collect();
                if sort_keys {
                    ordered.sort_by(|a, b| a.0.cmp(&b.0));
                }
                out.push_str("{\n");
                for (i, (k, v)) in ordered.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&" ".repeat(level + 1));
                    out.push_str(&esc_maybe_ascii(k, ensure_ascii));
                    out.push_str(": ");
                    v.write_pretty(out, level + 1, sort_keys, ensure_ascii);
                }
                out.push('\n');
                out.push_str(&" ".repeat(level));
                out.push('}');
            }
            Json::Str(s) => out.push_str(&esc_maybe_ascii(s, ensure_ascii)),
            _ => self.write(out),
        }
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => out.push_str(n),
            Json::Str(s) => out.push_str(&crate::json::esc(s)),
            Json::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Json::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&crate::json::esc(k));
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) => n.parse().ok(),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        match self {
            Json::Obj(fields) => fields
                .iter_mut()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// Python `d[key] = value`: replace in place, else append.
    pub fn set(&mut self, key: &str, value: Json) {
        if let Json::Obj(fields) = self {
            match fields.iter_mut().find(|(k, _)| k == key) {
                Some((_, v)) => *v = value,
                None => fields.push((key.to_string(), value)),
            }
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) => n.parse().ok(),
            Json::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            _ => None,
        }
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Num(n) => n.parse::<f64>().map(|v| v != 0.0).unwrap_or(false),
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }

    pub fn fields_mut(&mut self) -> &mut [(String, Json)] {
        match self {
            Json::Obj(f) => f,
            _ => &mut [],
        }
    }

    pub fn arr_mut(&mut self) -> &mut [Json] {
        match self {
            Json::Arr(a) => a,
            _ => &mut [],
        }
    }

    pub fn fields(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(f) => f,
            _ => &[],
        }
    }

    pub fn str(s: &str) -> Json {
        Json::Str(s.to_string())
    }

    pub fn int(v: i64) -> Json {
        Json::Num(v.to_string())
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<Json, String> {
    skip_ws(b, pos);
    match b.get(*pos) {
        Some(b'n') => lit(b, pos, "null", Json::Null),
        Some(b't') => lit(b, pos, "true", Json::Bool(true)),
        Some(b'f') => lit(b, pos, "false", Json::Bool(false)),
        Some(b'"') => Ok(Json::Str(parse_string(b, pos)?)),
        Some(b'[') => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            loop {
                items.push(parse_value(b, pos)?);
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err(format!("expected , or ] at {pos}")),
                }
            }
        }
        Some(b'{') => {
            *pos += 1;
            let mut fields = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Obj(fields));
            }
            loop {
                skip_ws(b, pos);
                let key = parse_string(b, pos)?;
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err(format!("expected : at {pos}"));
                }
                *pos += 1;
                let val = parse_value(b, pos)?;
                fields.push((key, val));
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Obj(fields));
                    }
                    _ => return Err(format!("expected , or }} at {pos}")),
                }
            }
        }
        Some(c) if *c == b'-' || c.is_ascii_digit() => {
            let start = *pos;
            while *pos < b.len()
                && matches!(b[*pos], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                *pos += 1;
            }
            Ok(Json::Num(
                std::str::from_utf8(&b[start..*pos]).unwrap().to_string(),
            ))
        }
        _ => Err(format!("unexpected byte at {pos}")),
    }
}

fn lit(b: &[u8], pos: &mut usize, word: &str, val: Json) -> Result<Json, String> {
    if b[*pos..].starts_with(word.as_bytes()) {
        *pos += word.len();
        Ok(val)
    } else {
        Err(format!("bad literal at {pos}"))
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, String> {
    if b.get(*pos) != Some(&b'"') {
        return Err(format!("expected string at {pos}"));
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        let c = *b.get(*pos).ok_or("unterminated string")?;
        *pos += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                let e = *b.get(*pos).ok_or("unterminated escape")?;
                *pos += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = hex4(b, pos)?;
                        if (0xD800..0xDC00).contains(&hi) {
                            // Surrogate pair.
                            if b.get(*pos) == Some(&b'\\') && b.get(*pos + 1) == Some(&b'u') {
                                *pos += 2;
                                let lo = hex4(b, pos)?;
                                let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            } else {
                                out.push('\u{FFFD}');
                            }
                        } else {
                            out.push(char::from_u32(hi).unwrap_or('\u{FFFD}'));
                        }
                    }
                    _ => return Err(format!("bad escape at {pos}")),
                }
            }
            _ => {
                // Copy the full UTF-8 sequence.
                let start = *pos - 1;
                let mut end = *pos;
                while end < b.len() && (b[end] & 0xC0) == 0x80 {
                    end += 1;
                }
                out.push_str(std::str::from_utf8(&b[start..end]).map_err(|e| e.to_string())?);
                *pos = end;
            }
        }
    }
}

fn hex4(b: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > b.len() {
        return Err("short \\u escape".into());
    }
    let s = std::str::from_utf8(&b[*pos..*pos + 4]).map_err(|e| e.to_string())?;
    *pos += 4;
    u32::from_str_radix(s, 16).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Result entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Entry {
    pub fields: Vec<(String, Json)>,
}

impl Entry {
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }

    /// Python `entry[key] = value`: replace in place, else append.
    pub fn set(&mut self, key: &str, value: Json) {
        match self.fields.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => self.fields.push((key.to_string(), value)),
        }
    }

    pub fn prototype(&self) -> Option<&str> {
        self.get_str("prototype")
    }

    pub fn confidence(&self) -> Option<&str> {
        self.get_str("sig_confidence")
    }

    pub fn source(&self) -> Option<&str> {
        self.get_str("sig_source")
    }

    pub fn evidence(&self) -> Vec<String> {
        match self.get("sig_evidence") {
            Some(Json::Arr(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn set_evidence(&mut self, ev: Vec<String>) {
        self.set(
            "sig_evidence",
            Json::Arr(ev.into_iter().map(Json::Str).collect()),
        );
    }

    /// Gate tier: the promotion-floor tier the inference layers
    /// used (`sig_confidence_gate` once display confidence has
    /// been recalibrated; the display tier before that).
    pub fn gate_confidence(&self) -> Option<&str> {
        self.get_str("sig_confidence_gate")
            .or_else(|| self.confidence())
    }

    /// Tier rank for demotion checks: high > medium > low > none.
    /// Ranks the gate tier, not the recalibrated display tier.
    pub fn tier_rank(&self) -> i32 {
        match self.gate_confidence() {
            Some("high") => 3,
            Some("medium") => 2,
            Some("low") => 1,
            _ => 0,
        }
    }

    /// Whether the signature crossed the promotion floor and is
    /// usable as a declaration.  This is the contract flag
    /// (`sig_usable`) written by the final recalibration step;
    /// before that step it falls back to the gate tier.  Display
    /// confidence (`sig_confidence`) is recalibrated from
    /// evidence volume afterwards and must not gate anything.
    pub fn usable(&self) -> bool {
        if let Some(b) = self.get("sig_usable").and_then(|v| v.as_bool()) {
            return b;
        }
        matches!(self.gate_confidence(), Some("medium") | Some("high"))
    }

    pub fn to_json(&self) -> Json {
        Json::Obj(self.fields.clone())
    }

    pub fn from_json(v: &Json) -> Entry {
        match v {
            Json::Obj(fields) => Entry { fields: fields.clone() },
            _ => Entry::default(),
        }
    }
}

/// module name -> export key -> entry, insertion-ordered.
#[derive(Debug, Clone, Default)]
pub struct Results {
    pub modules: Vec<(String, Vec<(String, Entry)>)>,
}

impl Results {
    pub fn from_json(v: &Json) -> Results {
        let mut modules = Vec::new();
        if let Json::Obj(mods) = v {
            for (name, entries) in mods {
                let mut list = Vec::new();
                if let Json::Obj(entries) = entries {
                    for (key, entry) in entries {
                        list.push((key.clone(), Entry::from_json(entry)));
                    }
                }
                modules.push((name.clone(), list));
            }
        }
        Results { modules }
    }

    pub fn to_json(&self) -> Json {
        Json::Obj(
            self.modules
                .iter()
                .map(|(name, entries)| {
                    (
                        name.clone(),
                        Json::Obj(
                            entries
                                .iter()
                                .map(|(k, e)| (k.clone(), e.to_json()))
                                .collect(),
                        ),
                    )
                })
                .collect(),
        )
    }

    pub fn module_index(&self, name: &str) -> Option<usize> {
        self.modules.iter().position(|(n, _)| n == name)
    }

    /// `{k.lower(): k for k in results}` — later keys win.
    pub fn by_lower(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for (name, _) in &self.modules {
            out.insert(name.to_lowercase(), name.clone());
        }
        out
    }

    pub fn entry(&self, module: &str, key: &str) -> Option<&Entry> {
        let (_, entries) = self.modules.iter().find(|(n, _)| n == module)?;
        entries.iter().find(|(k, _)| k == key).map(|(_, e)| e)
    }

    pub fn entry_mut(&mut self, module: &str, key: &str) -> Option<&mut Entry> {
        let (_, entries) = self.modules.iter_mut().find(|(n, _)| n == module)?;
        entries.iter_mut().find(|(k, _)| k == key).map(|(_, e)| e)
    }

    pub fn total(&self) -> usize {
        self.modules.iter().map(|(_, e)| e.len()).sum()
    }

    pub fn usable_count(&self) -> usize {
        self.modules
            .iter()
            .flat_map(|(_, entries)| entries.iter())
            .filter(|(_, e)| e.usable())
            .count()
    }
}

// ---------------------------------------------------------------------------
// Prototype parsing (port of infer_common.parse_prototype)
// ---------------------------------------------------------------------------

fn split_params(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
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

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parse 'RET Name(T1 a1, T2 a2)' -> (ret, [param types], argc).
/// (None, [], None) when unparseable; 'void' param list means 0.
pub fn parse_prototype(proto: &str) -> (Option<String>, Vec<String>, Option<usize>) {
    let s = proto.trim();
    if !s.ends_with(')') {
        return (None, Vec::new(), None);
    }
    // Regex: \s*(.+?)\s+(\*?\w+)\s*\((.*)\)\s*$ — the name token is
    // the word (optionally *-prefixed) right before the parameter
    // list's '('. Try '(' positions left to right (lazy ret).
    let bytes = s.as_bytes();
    let mut found = None;
    for i in 0..bytes.len() {
        if bytes[i] != b'(' {
            continue;
        }
        let prefix = s[..i].trim_end();
        // Trailing \w+ of prefix.
        let mut j = prefix.len();
        while j > 0 {
            let c = prefix.as_bytes()[j - 1];
            if c.is_ascii_alphanumeric() || c == b'_' {
                j -= 1;
            } else {
                break;
            }
        }
        if j == prefix.len() {
            continue; // no name token
        }
        let mut name_start = j;
        if name_start > 0 && prefix.as_bytes()[name_start - 1] == b'*' {
            name_start -= 1;
        }
        if name_start == 0 {
            continue; // no return type
        }
        let before = &prefix[..name_start];
        if !before.ends_with(|c: char| c.is_whitespace()) {
            continue; // regex needs \s+ between ret and name
        }
        let ret_raw = before.trim();
        if ret_raw.is_empty() {
            continue;
        }
        found = Some((ret_raw.to_string(), prefix[name_start..].to_string(), i));
        break;
    }
    let (ret_raw, name_token, paren) = match found {
        Some(v) => v,
        None => return (None, Vec::new(), None),
    };
    let mut ret = collapse_ws(&ret_raw);
    if name_token.starts_with('*') {
        // Pointer return with '*' glued to the name.
        ret = format!("{ret} *").trim().to_string();
    }
    let inner = s[paren + 1..s.len() - 1].trim();
    if inner.is_empty() || inner == "void" {
        return (Some(ret), Vec::new(), Some(0));
    }
    let params = split_params(inner);
    let mut types = Vec::new();
    for p in &params {
        let p = p.trim();
        if p == "..." {
            types.push("...".to_string());
            continue;
        }
        types.push(param_type(p));
    }
    let argc = types.len();
    (Some(ret), types, Some(argc))
}

/// Type part of one parameter: everything except the trailing
/// identifier (and any array/pointer declarator attached to it).
fn param_type(p: &str) -> String {
    let mut s = p.trim();
    // Optional array suffix: \s*\[[^\]]*\]
    if s.ends_with(']') {
        if let Some(open) = s.rfind('[') {
            if !s[open..].contains(']') || s[open + 1..s.len() - 1].contains(']') {
                // not a clean suffix; fall through
            } else {
                s = s[..open].trim_end();
            }
        }
    }
    // Trailing identifier [A-Za-z_]\w*
    let bytes = s.as_bytes();
    let mut j = bytes.len();
    while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
        j -= 1;
    }
    if j == bytes.len() || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
        return p.to_string();
    }
    // Before the identifier: optional \*\s*, then the type (group 1).
    let mut before = s[..j].trim_end();
    if let Some(stripped) = before.strip_suffix('*') {
        before = stripped.trim_end();
    }
    if before.is_empty() {
        return p.to_string();
    }
    let mut t = collapse_ws(before);
    if p.contains('*') && !t.ends_with('*') {
        t = format!("{t} *").trim().to_string();
    }
    t
}

/// Filed argc of an entry (parse of its prototype), or None.
pub fn filed_argc(entry: &Entry) -> Option<usize> {
    let proto = entry.prototype().unwrap_or("");
    parse_prototype(proto.trim_end_matches(';')).2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip() {
        let text = r#"{"a":[1,2.5,"x\né","😀",true,null],"b":{"c":"d"}}"#;
        let v = Json::parse(text).unwrap();
        assert_eq!(Json::parse(&v.to_compact()).unwrap(), v);
        assert_eq!(v.get("a").unwrap().as_arr().unwrap()[3].as_str(), Some("😀"));
    }

    #[test]
    fn prototype_basics() {
        assert_eq!(
            parse_prototype("DWORD Foo(LPVOID a0, LPSTR a1)"),
            (Some("DWORD".into()), vec!["LPVOID".into(), "LPSTR".into()], Some(2))
        );
        assert_eq!(parse_prototype("void Bar(void)").2, Some(0));
        assert_eq!(parse_prototype("int Baz(...)").1, vec!["...".to_string()]);
        assert_eq!(
            parse_prototype("struct hostent *gethostbyname(LPCSTR a0)").0,
            Some("struct hostent *".into())
        );
        assert_eq!(parse_prototype("not a prototype").2, None);
        assert_eq!(
            parse_prototype("DWORD F(unsigned long a0, DWORD *a1)").1,
            vec!["unsigned long".to_string(), "DWORD *".to_string()]
        );
    }
}

fn esc_maybe_ascii(s: &str, ensure_ascii: bool) -> String {
    if !ensure_ascii {
        return crate::json::esc(s);
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}
