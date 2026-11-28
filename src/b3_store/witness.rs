//! Generic detached binary `WitnessStore` for Stage 4 (`b3-only`).
//!
//! `git-bolt` intentionally links ZERO signature libraries (`signet`, GPG, SSH, etc.).
//! Instead, Stage 4 stores detached witness records `(target_kind, target_oid, suite_tag[8],
//! payload)` authenticated by BLAKE3 (`CTX_WITNESS`) in `.git/bolt/witnesses/`:
//! - Keeps commit objects tiny (~250 B) for fast graph walks.
//! - Preserves any legacy `gpgsig` / signed-tag armor verbatim across Stage 3 -> Stage 4 cutover.
//! - Lets separate external signing tools (such as `git-signet` for BLINCS, GPG, or SSH) attach
//!   and verify witnesses cleanly without bloating `git-bolt`.

use crate::canonical::{B3Kind, B3Oid, ContextKeys};
use crate::hex::to_hex;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const WITNESS_MAGIC: &[u8; 8] = b"BOLTWIT1";
pub const SUITE_LEGACY_GPGSIG: [u8; 8] = *b"GPGSIG01";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetachedWitness {
    pub target_kind: B3Kind,
    pub target_oid: B3Oid,
    pub suite_tag: [u8; 8],
    pub payload: Vec<u8>,
}

impl DetachedWitness {
    pub fn record_id(&self, ctx: &ContextKeys) -> B3Oid {
        let encoded = self.encode_body();
        ctx.hash_witness(&encoded)
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 1 + 32 + 8 + 4 + self.payload.len());
        buf.extend_from_slice(WITNESS_MAGIC);
        buf.push(self.target_kind as u8);
        buf.extend_from_slice(&self.target_oid);
        buf.extend_from_slice(&self.suite_tag);
        buf.extend_from_slice(&u32::try_from(self.payload.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    pub fn encode(&self, ctx: &ContextKeys) -> Vec<u8> {
        let mut buf = self.encode_body();
        let sum = ctx.hash_witness(&buf);
        buf.extend_from_slice(&sum);
        buf
    }

    pub fn decode(raw: &[u8], ctx: &ContextKeys) -> Result<Self, String> {
        if raw.len() < 8 + 1 + 32 + 8 + 4 + 32 {
            return Err("truncated detached witness record".into());
        }
        if &raw[..8] != WITNESS_MAGIC {
            return Err("bad detached witness magic".into());
        }
        let body = &raw[..raw.len() - 32];
        let stored_sum: B3Oid = raw[raw.len() - 32..].try_into().unwrap();
        let actual_sum = ctx.hash_witness(body);
        if actual_sum != stored_sum {
            return Err(format!("detached witness checksum mismatch: stored {}, computed {}", to_hex(&stored_sum), to_hex(&actual_sum)));
        }
        let target_kind = B3Kind::from_u8(body[8])?;
        let target_oid: B3Oid = body[9..41].try_into().unwrap();
        let suite_tag: [u8; 8] = body[41..49].try_into().unwrap();
        let plen = usize::try_from(u32::from_le_bytes(body[49..53].try_into().unwrap())).unwrap();
        if 53 + plen != body.len() {
            return Err("corrupt detached witness payload length".into());
        }
        Ok(Self { target_kind, target_oid, suite_tag, payload: body[53..].to_vec() })
    }
}

pub fn write_witness(witnesses_dir: &Path, ctx: &ContextKeys, w: &DetachedWitness) -> Result<B3Oid, String> {
    let target_dir = witnesses_dir.join(to_hex(&w.target_oid));
    fs::create_dir_all(&target_dir).map_err(|e| format!("create witness dir: {e}"))?;
    let id = w.record_id(ctx);
    let final_path = target_dir.join(format!("{}.wit", to_hex(&id)));
    if final_path.exists() {
        return Ok(id);
    }
    let raw = w.encode(ctx);
    let tmp = target_dir.join(format!(".{}.{}.tmp", to_hex(&id), std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create tmp witness: {e}"))?;
    if let Err(e) = f.write_all(&raw).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write tmp witness: {e}"));
    }
    fs::rename(&tmp, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("install witness: {e}")
    })?;
    Ok(id)
}

pub fn list_witnesses_for(witnesses_dir: &Path, ctx: &ContextKeys, target_oid: &B3Oid) -> Result<Vec<DetachedWitness>, String> {
    let target_dir = witnesses_dir.join(to_hex(target_oid));
    if !target_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut entries: Vec<_> =
        fs::read_dir(&target_dir).map_err(|e| format!("read witness dir: {e}"))?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("wit") {
            continue;
        }
        let raw = fs::read(&path).map_err(|e| format!("read witness {}: {e}", path.display()))?;
        let w = DetachedWitness::decode(&raw, ctx)?;
        if w.target_oid != *target_oid {
            return Err(format!("witness {} target_oid mismatch", path.display()));
        }
        out.push(w);
    }
    Ok(out)
}

pub fn list_all_witnesses(witnesses_dir: &Path, ctx: &ContextKeys) -> Result<Vec<DetachedWitness>, String> {
    if !witnesses_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut dirs: Vec<_> =
        fs::read_dir(witnesses_dir).map_err(|e| format!("read witnesses dir: {e}"))?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    dirs.sort_by_key(|e| e.file_name());
    for d in dirs {
        let p = d.path();
        if !p.is_dir() {
            continue;
        }
        let mut files: Vec<_> = fs::read_dir(&p).map_err(|e| format!("read witness subdir: {e}"))?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        files.sort_by_key(|e| e.file_name());
        for f in files {
            let fp = f.path();
            if fp.extension().and_then(|s| s.to_str()) != Some("wit") {
                continue;
            }
            let raw = fs::read(&fp).map_err(|e| format!("read witness {}: {e}", fp.display()))?;
            out.push(DetachedWitness::decode(&raw, ctx)?);
        }
    }
    Ok(out)
}
