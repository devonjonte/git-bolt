//! Stage 4 (`b3-only`) hash-chained `audit.log` (`SPEC.md §6.5`) and static read-only
//! `legacy-sha1.map` (`BOLTMAP1`, `SPEC.md §6.6`).
//!
//! Zero SHA-1 hashing code: `legacy-sha1.map` resolves historical 40-hex SHA-1 commit mentions
//! strictly via binary search over a static BLAKE3-authenticated table emitted once at cutover.

use crate::canonical::{B3Oid, ContextKeys, ZERO_B3, sanitize_for_tty};
use crate::hex::{decode_lower_hex, to_hex};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LEGACY_MAP_MAGIC: &[u8; 8] = b"BOLTMAP1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub entry_b3: B3Oid,
    pub prev_b3: B3Oid,
    pub timestamp: u64,
    pub action: String,
    pub refname: String,
    pub old_b3: B3Oid,
    pub new_b3: B3Oid,
    pub source: String,
}

fn sanitize_field(s: &str) -> String {
    sanitize_for_tty(s).replace(['\t', '\n', '\r'], " ")
}

fn unix_now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Read and strictly verify every entry in the BLAKE3 hash-chained `audit.log`.
pub fn verify_and_read_audit_log(path: &Path, ctx: &ContextKeys) -> Result<Vec<AuditEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("read audit.log {}: {e}", path.display()))?;
    let mut expected_prev = ZERO_B3;
    let mut entries = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let Some((entry_hex, rest)) = line.split_once('\t') else {
            return Err(format!("audit.log line {}: missing entry hash tab", line_no + 1));
        };
        let entry_b3 = decode_lower_hex::<32>(entry_hex).map_err(|e| format!("audit.log line {}: bad entry_b3: {e}", line_no + 1))?;
        let computed = ctx.hash_audit(rest.as_bytes());
        if computed != entry_b3 {
            return Err(format!("audit.log line {} TAMPERED: stored {}, computed {}", line_no + 1, to_hex(&entry_b3), to_hex(&computed)));
        }
        let cols: Vec<&str> = rest.split('\t').collect();
        if cols.len() != 7 {
            return Err(format!("audit.log line {}: expected 7 payload columns, got {}", line_no + 1, cols.len()));
        }
        let prev_b3 = decode_lower_hex::<32>(cols[0]).map_err(|e| format!("audit.log line {}: bad prev_b3: {e}", line_no + 1))?;
        if prev_b3 != expected_prev {
            return Err(format!("audit.log line {} chain break: expected prev {}, got {}", line_no + 1, to_hex(&expected_prev), to_hex(&prev_b3)));
        }
        let timestamp = cols[1].parse::<u64>().map_err(|_| format!("audit.log line {}: bad timestamp", line_no + 1))?;
        let action = cols[2].to_owned();
        let refname = cols[3].to_owned();
        let old_b3 = decode_lower_hex::<32>(cols[4]).map_err(|e| format!("audit.log line {}: bad old_b3: {e}", line_no + 1))?;
        let new_b3 = decode_lower_hex::<32>(cols[5]).map_err(|e| format!("audit.log line {}: bad new_b3: {e}", line_no + 1))?;
        let source = cols[6].to_owned();

        expected_prev = entry_b3;
        entries.push(AuditEntry { entry_b3, prev_b3, timestamp, action, refname, old_b3, new_b3, source });
    }
    Ok(entries)
}

/// Append a verified BLAKE3-chained record to `audit.log` (first validating the existing chain).
pub fn append_audit_entry(
    path: &Path,
    ctx: &ContextKeys,
    action: &str,
    refname: &str,
    old_b3: &B3Oid,
    new_b3: &B3Oid,
    source: &str,
) -> Result<AuditEntry, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create audit dir: {e}"))?;
    }
    let existing = verify_and_read_audit_log(path, ctx)?;
    let prev_b3 = existing.last().map(|e| e.entry_b3).unwrap_or(ZERO_B3);
    let ts = unix_now_secs();
    let act = sanitize_field(action);
    let rname = sanitize_field(refname);
    let src = sanitize_field(source);
    let payload = format!("{}\t{ts}\t{act}\t{rname}\t{}\t{}\t{src}", to_hex(&prev_b3), to_hex(old_b3), to_hex(new_b3));
    let entry_b3 = ctx.hash_audit(payload.as_bytes());
    let line = format!("{}\t{payload}\n", to_hex(&entry_b3));

    let mut f = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("open audit.log: {e}"))?;
    f.write_all(line.as_bytes()).map_err(|e| format!("write audit.log: {e}"))?;

    Ok(AuditEntry { entry_b3, prev_b3, timestamp: ts, action: act, refname: rname, old_b3: *old_b3, new_b3: *new_b3, source: src })
}

/// Static read-only `(legacy_sha1[20] -> b3_commit[32])` table generated once at Stage 3 -> Stage 4 cutover.
#[derive(Clone, Debug, Default)]
pub struct LegacySha1Map {
    /// Sorted ascending by 20-byte legacy SHA-1 key.
    pub entries: Vec<([u8; 20], B3Oid)>,
}

impl LegacySha1Map {
    pub fn from_pairs(mut pairs: Vec<([u8; 20], B3Oid)>) -> Self {
        pairs.sort_unstable_by_key(|p| p.0);
        pairs.dedup_by_key(|p| p.0);
        Self { entries: pairs }
    }

    pub fn lookup_sha1(&self, sha1: &[u8; 20]) -> Option<B3Oid> {
        self.entries.binary_search_by_key(sha1, |p| p.0).ok().map(|i| self.entries[i].1)
    }

    pub fn lookup_b3(&self, b3: &B3Oid) -> Option<[u8; 20]> {
        self.entries.iter().find(|(_, v)| v == b3).map(|(k, _)| *k)
    }

    pub fn save(&self, path: &Path, ctx: &ContextKeys) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create legacy-map dir: {e}"))?;
        }
        let mut buf = Vec::with_capacity(12 + self.entries.len() * 52 + 32);
        buf.extend_from_slice(LEGACY_MAP_MAGIC);
        buf.extend_from_slice(&u32::try_from(self.entries.len()).unwrap().to_le_bytes());
        for (sha1, b3) in &self.entries {
            buf.extend_from_slice(sha1);
            buf.extend_from_slice(b3);
        }
        let sum = ctx.hash_legacy_map(&buf);
        buf.extend_from_slice(&sum);

        let tmp = path.with_extension(format!("map.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create tmp legacy-map: {e}"))?;
        if let Err(e) = f.write_all(&buf) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write tmp legacy-map: {e}"));
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("install legacy-map: {e}")
        })?;
        Ok(())
    }

    pub fn load(path: &Path, ctx: &ContextKeys) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read(path).map_err(|e| format!("read legacy-sha1.map {}: {e}", path.display()))?;
        if raw.len() < 12 + 32 {
            return Err(format!("truncated legacy-sha1.map {}", path.display()));
        }
        if &raw[..8] != LEGACY_MAP_MAGIC {
            return Err(format!("bad legacy-sha1.map magic in {}", path.display()));
        }
        let body = &raw[..raw.len() - 32];
        let stored_sum: B3Oid = raw[raw.len() - 32..].try_into().unwrap();
        let actual_sum = ctx.hash_legacy_map(body);
        if actual_sum != stored_sum {
            return Err(format!("legacy-sha1.map checksum mismatch: stored {}, computed {}", to_hex(&stored_sum), to_hex(&actual_sum)));
        }
        let count = usize::try_from(u32::from_le_bytes(body[8..12].try_into().unwrap())).unwrap();
        if 12 + count * 52 != body.len() {
            return Err("corrupt legacy-sha1.map entry count".into());
        }
        let mut entries = Vec::with_capacity(count);
        for rec in body[12..].as_chunks::<52>().0 {
            let sha1: [u8; 20] = rec[0..20].try_into().unwrap();
            let b3: B3Oid = rec[20..52].try_into().unwrap();
            if let Some((prev, _)) = entries.last()
                && *prev >= sha1
            {
                return Err("unsorted or duplicate keys in legacy-sha1.map".into());
            }
            entries.push((sha1, b3));
        }
        Ok(Self { entries })
    }
}
