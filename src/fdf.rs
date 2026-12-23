//! Default-registry (`.fdf`) record parser (cycle 132, AA7 / P74).
//!
//! Some images carry no registry hive (`system.hv` / `user.hv`)
//! but do carry a default-registry file among the ROM files
//! (the image's own filesystem layer references it as the
//! registry restore source).  The record format below was
//! derived from the data itself, not from any external
//! specification: an 8-byte header followed by records of the
//! form `[u16 len][u16 type]` where `len + 4` is the total
//! record size and the records walk exactly to EOF.
//!
//! - type 1 (key):   `[u16 root][u16 name_chars][UTF-16LE name]`
//!   where `name_chars` counts the terminating NUL when present.
//! - type 2 (value): `[u16 regtype][u16 name_chars]
//!   [u16 data_bytes][UTF-16LE name][data]`, attached to the
//!   most recent key record.
//!
//! Parsing is strict and all-or-nothing: any structural anomaly
//! (truncation, unknown record type, internal length mismatch,
//! value before any key, undecodable name, duplicate value name
//! within a key, duplicate `(root, key)` pair) makes the whole
//! file abstain with a reason instead of guessing.  The `root`
//! field is reported as stored; no root-to-hive mapping is
//! asserted, because the image evidence does not establish one.
//!
//! Record-only consumer: kit generation records the parsed
//! counts and the `Prefix`/`Dll`/`Index` registrations in
//! `registry.txt`.  Nothing here feeds signature inference:
//! a registration fact does not encode argc or types (cycle 132
//! census: 0 signature-encoding fields; every prefix-registered
//! module's stream-verb declarations were already at contract).

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdfValue {
    pub name: String,
    pub regtype: u16,
    pub data: Vec<u8>,
}

impl FdfValue {
    /// UTF-16LE string value (regtype 1), trailing NULs stripped.
    /// `None` for other regtypes or undecodable data.
    pub fn as_string(&self) -> Option<String> {
        if self.regtype != 1 || self.data.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = self
            .data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units).ok()?;
        Some(s.trim_end_matches('\0').to_string())
    }

    /// DWORD value (regtype 4 with exactly 4 data bytes).
    pub fn as_u32(&self) -> Option<u32> {
        if self.regtype != 4 || self.data.len() != 4 {
            return None;
        }
        Some(u32::from_le_bytes(self.data[..4].try_into().ok()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdfKey {
    pub root: u16,
    pub name: String,
    pub values: Vec<FdfValue>,
}

impl FdfKey {
    /// Value lookup by name.  Exact match first, then
    /// case-insensitive: the data itself contains case variants
    /// (`Dll` alongside one `DLL`), so registration readers must
    /// not depend on one spelling.
    pub fn get(&self, name: &str) -> Option<&FdfValue> {
        self.values
            .iter()
            .find(|v| v.name == name)
            .or_else(|| {
                self.values
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case(name))
            })
    }
}

/// One `Prefix`/`Dll`/`Index` registration record: a key that
/// carries a string `Prefix` and/or string `Dll` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdfRegistration {
    pub root: u16,
    pub key: String,
    pub prefix: Option<String>,
    pub index: Option<u32>,
    pub dll: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdfRegistry {
    /// ROM file name the records came from (e.g. `default.fdf`).
    pub source_name: String,
    pub keys: Vec<FdfKey>,
}

impl FdfRegistry {
    pub fn value_count(&self) -> usize {
        self.keys.iter().map(|k| k.values.len()).sum()
    }

    /// Key counts by stored root id, ascending.
    pub fn root_counts(&self) -> Vec<(u16, usize)> {
        let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
        for k in &self.keys {
            *counts.entry(k.root).or_default() += 1;
        }
        counts.into_iter().collect()
    }

    /// Registrations in file order: keys with a string `Prefix`
    /// and/or string `Dll` value.  `Index` is read as DWORD;
    /// a non-DWORD `Index` is reported as absent rather than
    /// coerced.
    pub fn registrations(&self) -> Vec<FdfRegistration> {
        let mut out = Vec::new();
        for k in &self.keys {
            let prefix = k.get("Prefix").and_then(|v| v.as_string());
            let dll = k.get("Dll").and_then(|v| v.as_string());
            if prefix.is_none() && dll.is_none() {
                continue;
            }
            out.push(FdfRegistration {
                root: k.root,
                key: k.name.clone(),
                prefix,
                index: k.get("Index").and_then(|v| v.as_u32()),
                dll,
            });
        }
        out
    }
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
}

fn utf16_name(data: &[u8], off: usize, chars: usize) -> Result<String, String> {
    let bytes = data
        .get(off..off + 2 * chars)
        .ok_or_else(|| "name overruns record".to_string())?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units)
        .map_err(|_| "name is not valid UTF-16".to_string())?;
    Ok(s.trim_end_matches('\0').to_string())
}

/// Parse one `.fdf` byte string.  Strict: any anomaly abstains
/// the whole file with `Err(reason)`.
pub fn parse_fdf(source_name: &str, data: &[u8]) -> Result<FdfRegistry, String> {
    if data.len() < 8 {
        return Err(format!(
            "{source_name}: {} byte(s), shorter than the 8-byte header",
            data.len()
        ));
    }
    let mut keys: Vec<FdfKey> = Vec::new();
    let mut off = 8usize;
    while off < data.len() {
        let (len, typ) = match (u16_at(data, off), u16_at(data, off + 2)) {
            (Some(l), Some(t)) => (l as usize, t),
            _ => {
                return Err(format!(
                    "{source_name}: truncated record header at offset {off}"
                ))
            }
        };
        let total = len + 4;
        if off + total > data.len() {
            return Err(format!(
                "{source_name}: record at offset {off} overruns EOF \
                 (total {total}, file {})",
                data.len()
            ));
        }
        match typ {
            1 => {
                let root = u16_at(data, off + 4)
                    .ok_or_else(|| format!("{source_name}: short key record at {off}"))?;
                let nch = u16_at(data, off + 6)
                    .ok_or_else(|| format!("{source_name}: short key record at {off}"))?
                    as usize;
                if 8 + 2 * nch != total {
                    return Err(format!(
                        "{source_name}: key record at offset {off} has \
                         inconsistent lengths (total {total}, name_chars {nch})"
                    ));
                }
                let name = utf16_name(data, off + 8, nch)
                    .map_err(|e| format!("{source_name}: key at offset {off}: {e}"))?;
                if keys
                    .iter()
                    .any(|k| k.root == root && k.name.eq_ignore_ascii_case(&name))
                {
                    return Err(format!(
                        "{source_name}: duplicate key (root {root}, {name:?})"
                    ));
                }
                keys.push(FdfKey {
                    root,
                    name,
                    values: Vec::new(),
                });
            }
            2 => {
                let cur = match keys.last_mut() {
                    Some(c) => c,
                    None => {
                        return Err(format!(
                            "{source_name}: value record at offset {off} \
                             before any key record"
                        ))
                    }
                };
                let regtype = u16_at(data, off + 4).ok_or_else(|| {
                    format!("{source_name}: short value record at {off}")
                })?;
                let nch = u16_at(data, off + 6).ok_or_else(|| {
                    format!("{source_name}: short value record at {off}")
                })? as usize;
                let dlen = u16_at(data, off + 8).ok_or_else(|| {
                    format!("{source_name}: short value record at {off}")
                })? as usize;
                if 10 + 2 * nch + dlen != total {
                    return Err(format!(
                        "{source_name}: value record at offset {off} has \
                         inconsistent lengths (total {total}, \
                         name_chars {nch}, data_bytes {dlen})"
                    ));
                }
                let name = utf16_name(data, off + 10, nch)
                    .map_err(|e| format!("{source_name}: value at offset {off}: {e}"))?;
                if cur
                    .values
                    .iter()
                    .any(|v| v.name.eq_ignore_ascii_case(&name))
                {
                    return Err(format!(
                        "{source_name}: duplicate value name {name:?} \
                         under key {:?}",
                        cur.name
                    ));
                }
                let vdata = data[off + 10 + 2 * nch..off + 10 + 2 * nch + dlen]
                    .to_vec();
                cur.values.push(FdfValue {
                    name,
                    regtype,
                    data: vdata,
                });
            }
            other => {
                return Err(format!(
                    "{source_name}: unknown record type {other} at offset {off}"
                ))
            }
        }
        off += total;
    }
    if off != data.len() {
        return Err(format!(
            "{source_name}: records end at {off}, file is {} bytes",
            data.len()
        ));
    }
    Ok(FdfRegistry {
        source_name: source_name.to_string(),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        let mut out: Vec<u8> = s
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn key_rec(root: u16, name: &str) -> Vec<u8> {
        let nb = utf16z(name);
        let total = 8 + nb.len();
        let mut out = Vec::new();
        out.extend_from_slice(&((total - 4) as u16).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&root.to_le_bytes());
        out.extend_from_slice(&((nb.len() / 2) as u16).to_le_bytes());
        out.extend_from_slice(&nb);
        out
    }

    fn val_rec(regtype: u16, name: &str, data: &[u8]) -> Vec<u8> {
        let nb = utf16z(name);
        let total = 10 + nb.len() + data.len();
        let mut out = Vec::new();
        out.extend_from_slice(&((total - 4) as u16).to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&regtype.to_le_bytes());
        out.extend_from_slice(&((nb.len() / 2) as u16).to_le_bytes());
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&nb);
        out.extend_from_slice(data);
        out
    }

    fn sample() -> Vec<u8> {
        let mut d = vec![0u8; 8];
        d.extend(key_rec(2, "Drivers\\BuiltIn\\Thing"));
        d.extend(val_rec(1, "Prefix", &utf16z("THG")));
        d.extend(val_rec(4, "Index", &3u32.to_le_bytes()));
        d.extend(val_rec(1, "DLL", &utf16z("thing.dll")));
        d.extend(key_rec(0, "CLSID\\{x}"));
        d.extend(val_rec(1, "Default", &utf16z("Thing")));
        d
    }

    #[test]
    fn parses_keys_values_and_registrations() {
        let reg = parse_fdf("default.fdf", &sample()).unwrap();
        assert_eq!(reg.keys.len(), 2);
        assert_eq!(reg.value_count(), 4);
        assert_eq!(reg.root_counts(), vec![(0, 1), (2, 1)]);
        let regs = reg.registrations();
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].prefix.as_deref(), Some("THG"));
        assert_eq!(regs[0].index, Some(3));
        // Case-variant value name (DLL) resolves as Dll.
        assert_eq!(regs[0].dll.as_deref(), Some("thing.dll"));
    }

    #[test]
    fn header_only_is_empty_registry() {
        let reg = parse_fdf("default.fdf", &[0u8; 8]).unwrap();
        assert_eq!(reg.keys.len(), 0);
        assert_eq!(reg.value_count(), 0);
    }

    #[test]
    fn abstains_on_anomalies() {
        // Shorter than header.
        assert!(parse_fdf("x.fdf", &[0u8; 4]).is_err());
        // Truncated record.
        let mut d = sample();
        d.truncate(d.len() - 2);
        assert!(parse_fdf("x.fdf", &d).is_err());
        // Unknown record type.
        let mut d = vec![0u8; 8];
        d.extend_from_slice(&4u16.to_le_bytes());
        d.extend_from_slice(&9u16.to_le_bytes());
        d.extend_from_slice(&[0u8; 4]);
        assert!(parse_fdf("x.fdf", &d).is_err());
        // Value before any key.
        let mut d = vec![0u8; 8];
        d.extend(val_rec(1, "Prefix", &utf16z("THG")));
        assert!(parse_fdf("x.fdf", &d).is_err());
        // Duplicate value name (case-insensitive) under one key.
        let mut d = vec![0u8; 8];
        d.extend(key_rec(2, "K"));
        d.extend(val_rec(1, "Dll", &utf16z("a.dll")));
        d.extend(val_rec(1, "DLL", &utf16z("b.dll")));
        assert!(parse_fdf("x.fdf", &d).is_err());
        // Duplicate (root, key).
        let mut d = vec![0u8; 8];
        d.extend(key_rec(2, "K"));
        d.extend(key_rec(2, "k"));
        assert!(parse_fdf("x.fdf", &d).is_err());
        // Inconsistent internal length.
        let mut d = vec![0u8; 8];
        let mut rec = key_rec(2, "K");
        rec[6] = 9; // name_chars lies
        d.extend(rec);
        assert!(parse_fdf("x.fdf", &d).is_err());
    }

    #[test]
    fn value_accessors_are_type_strict() {
        let s = FdfValue {
            name: "Prefix".into(),
            regtype: 1,
            data: utf16z("THG"),
        };
        assert_eq!(s.as_string().as_deref(), Some("THG"));
        assert_eq!(s.as_u32(), None);
        let n = FdfValue {
            name: "Index".into(),
            regtype: 4,
            data: 7u32.to_le_bytes().to_vec(),
        };
        assert_eq!(n.as_u32(), Some(7));
        assert_eq!(n.as_string(), None);
        let bin = FdfValue {
            name: "Blob".into(),
            regtype: 3,
            data: vec![1, 2, 3],
        };
        assert_eq!(bin.as_string(), None);
        assert_eq!(bin.as_u32(), None);
    }
}
