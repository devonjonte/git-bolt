//! Stage 4 (`b3-only`) `B3Pack` v1 storage format (`BOLTPK01` / `BOLTEND1`, `SPEC.md §6.2`).
//!
//! Features:
//! - Explicit object directory `(kind, codec, b3_oid, offset, raw_len, stored_len)` up front.
//! - 64 KiB chunk BLAKE3 Merkle tree covering bytes `0 .. trailer_offset` (`CTX_PACK_CHUNK` + `CTX_PACK_ROOT`).
//! - Exact fault pinpointing: on any 1-bit disk/network corruption, `audit_pack` identifies the
//!   exact corrupted 64 KiB chunk index(es) AND every overlapping object OID.
//! - Pure `#![forbid(unsafe_code)]`, zero SHA-1, zero `Drop`.

use crate::canonical::{B3Kind, B3Oid, ContextKeys, compute_chunk_merkle_root};
use crate::hex::to_hex;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const PACK_MAGIC: &[u8; 8] = b"BOLTPK01";
pub const PACK_END_MAGIC: &[u8; 8] = b"BOLTEND1";
pub const PACK_HEADER_LEN: usize = 24;
pub const PACK_DIR_ENTRY_LEN: usize = 58;
pub const PACK_FOOTER_LEN: usize = 32 + 8 + 8; // pack_root(32) + end_magic(8) + trailer_off(8)
pub const PACK_CHUNK_SIZE: u32 = 65_536;
pub const CODEC_RAW: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackEntry {
    pub kind: B3Kind,
    pub codec: u8,
    pub oid: B3Oid,
    pub offset: u64,
    pub raw_len: u64,
    pub stored_len: u64,
}

#[derive(Clone, Debug)]
pub struct PackIndex {
    pub pack_root: B3Oid,
    pub chunk_size: u32,
    pub trailer_offset: u64,
    pub entries: Vec<PackEntry>,
    pub by_oid: HashMap<B3Oid, usize>,
}

#[derive(Clone, Debug)]
pub struct PackAuditReport {
    pub pack_root: B3Oid,
    pub entries_checked: usize,
    pub chunks_checked: usize,
    pub corrupted_chunks: Vec<u32>,
    pub corrupted_objects: Vec<(B3Kind, B3Oid, String)>,
}

impl PackAuditReport {
    pub fn is_clean(&self) -> bool {
        self.corrupted_chunks.is_empty() && self.corrupted_objects.is_empty()
    }
}

/// Encode an immutable `B3Pack` v1 byte stream from `(kind, oid, raw_bytes)` objects and return
/// `(pack_bytes, pack_root)`. Objects are verified against `oid` before writing!
pub fn encode_b3pack(ctx: &ContextKeys, objects: &[(B3Kind, B3Oid, Vec<u8>)]) -> Result<(Vec<u8>, B3Oid), String> {
    let mut seen: HashMap<B3Oid, B3Kind> = HashMap::with_capacity(objects.len());
    let mut unique: Vec<&(B3Kind, B3Oid, Vec<u8>)> = Vec::with_capacity(objects.len());
    for obj in objects {
        if let Some(&prev_kind) = seen.get(&obj.1) {
            if prev_kind != obj.0 {
                return Err(format!("conflicting object kind for {}", to_hex(&obj.1)));
            }
            continue;
        }
        let actual = ctx.hash_object(obj.0, &obj.2);
        if actual != obj.1 {
            return Err(format!("refusing to pack object with mismatched OID: declared {}, computed {}", to_hex(&obj.1), to_hex(&actual)));
        }
        seen.insert(obj.1, obj.0);
        unique.push(obj);
    }

    let payload_total: usize = unique.iter().map(|o| o.2.len()).sum();
    let dir_offset = u64::try_from(PACK_HEADER_LEN + payload_total).map_err(|_| "pack payload overflow".to_string())?;
    let entry_count = u32::try_from(unique.len()).map_err(|_| "too many objects in single B3Pack".to_string())?;
    let dir_bytes_len = unique.len().checked_mul(PACK_DIR_ENTRY_LEN).ok_or_else(|| "pack directory overflow".to_string())?;
    let trailer_offset = dir_offset.checked_add(u64::try_from(dir_bytes_len).unwrap()).ok_or_else(|| "pack size overflow".to_string())?;
    let chunk_size_usize = usize::try_from(PACK_CHUNK_SIZE).unwrap();
    let chunk_count = usize::try_from(trailer_offset).unwrap().div_ceil(chunk_size_usize).max(1);

    let total_est = usize::try_from(trailer_offset).unwrap() + 4 + chunk_count * 32 + PACK_FOOTER_LEN;
    let mut buf = Vec::with_capacity(total_est);

    // 1. Header (24 bytes)
    buf.extend_from_slice(PACK_MAGIC);
    buf.extend_from_slice(&PACK_CHUNK_SIZE.to_le_bytes());
    buf.extend_from_slice(&entry_count.to_le_bytes());
    buf.extend_from_slice(&dir_offset.to_le_bytes());
    assert_eq!(buf.len(), PACK_HEADER_LEN);

    // 2. Payload stream + record offsets
    let mut entries: Vec<PackEntry> = Vec::with_capacity(unique.len());
    for (kind, oid, bytes) in &unique {
        let offset = u64::try_from(buf.len()).unwrap();
        let len = u64::try_from(bytes.len()).unwrap();
        buf.extend_from_slice(bytes);
        entries.push(PackEntry { kind: *kind, codec: CODEC_RAW, oid: *oid, offset, raw_len: len, stored_len: len });
    }
    assert_eq!(u64::try_from(buf.len()).unwrap(), dir_offset);

    // 3. Object Directory (58 bytes/entry)
    for e in &entries {
        buf.push(e.kind as u8);
        buf.push(e.codec);
        buf.extend_from_slice(&e.oid);
        buf.extend_from_slice(&e.offset.to_le_bytes());
        buf.extend_from_slice(&e.raw_len.to_le_bytes());
        buf.extend_from_slice(&e.stored_len.to_le_bytes());
    }
    assert_eq!(u64::try_from(buf.len()).unwrap(), trailer_offset);

    // 4. Chunk Authentication Trailer (64 KiB BLAKE3 chunk Merkle tree)
    let mut chunk_hashes: Vec<B3Oid> = Vec::with_capacity(chunk_count);
    for (idx, chunk) in buf.chunks(chunk_size_usize).enumerate() {
        chunk_hashes.push(ctx.hash_pack_chunk(u64::try_from(idx).unwrap(), chunk));
    }
    let pack_root = compute_chunk_merkle_root(ctx, &chunk_hashes);

    buf.extend_from_slice(&u32::try_from(chunk_hashes.len()).unwrap().to_le_bytes());
    for h in &chunk_hashes {
        buf.extend_from_slice(h);
    }
    buf.extend_from_slice(&pack_root);
    buf.extend_from_slice(PACK_END_MAGIC);
    buf.extend_from_slice(&trailer_offset.to_le_bytes());

    Ok((buf, pack_root))
}

/// Atomically write a `B3Pack` file into `packs_dir` named `<pack_root_hex>.b3pk`.
pub fn write_b3pack_file(packs_dir: &Path, ctx: &ContextKeys, objects: &[(B3Kind, B3Oid, Vec<u8>)]) -> Result<(B3Oid, std::path::PathBuf), String> {
    fs::create_dir_all(packs_dir).map_err(|e| format!("create packs dir: {e}"))?;
    let (bytes, pack_root) = encode_b3pack(ctx, objects)?;
    let final_path = packs_dir.join(format!("{}.b3pk", to_hex(&pack_root)));
    if final_path.exists() {
        return Ok((pack_root, final_path));
    }
    let tmp_path = packs_dir.join(format!(".{}.{}.tmp", to_hex(&pack_root), std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp_path).map_err(|e| format!("create tmp pack: {e}"))?;
    if let Err(e) = f.write_all(&bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write tmp pack: {e}"));
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename pack: {e}")
    })?;
    Ok((pack_root, final_path))
}

/// Read an object payload using an already-open pack file handle (avoiding repeated open/close syscalls).
pub fn read_pack_entry_from_file(f: &mut File, ctx: &ContextKeys, entry: &PackEntry) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(entry.offset)).map_err(|e| format!("seek pack entry: {e}"))?;
    let len = usize::try_from(entry.stored_len).map_err(|_| "object exceeds platform memory".to_string())?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|e| format!("read pack entry: {e}"))?;
    let actual = ctx.hash_object(entry.kind, &buf);
    if actual != entry.oid {
        return Err(format!("B3Pack object {} ({}) hash mismatch: computed {}", to_hex(&entry.oid), entry.kind.as_str(), to_hex(&actual)));
    }
    Ok(buf)
}

/// Parse the header, footer, and object directory of an existing `B3Pack` file without reading payloads.
pub fn load_pack_index(path: &Path) -> Result<PackIndex, String> {
    let mut f = File::open(path).map_err(|e| format!("open pack {}: {e}", path.display()))?;
    let file_len = f.metadata().map_err(|e| format!("stat pack {}: {e}", path.display()))?.len();
    if file_len < u64::try_from(PACK_HEADER_LEN + 4 + PACK_FOOTER_LEN).unwrap() {
        return Err(format!("truncated B3Pack {}", path.display()));
    }

    let mut hdr = [0u8; PACK_HEADER_LEN];
    f.read_exact(&mut hdr).map_err(|e| format!("read pack header: {e}"))?;
    if &hdr[..8] != PACK_MAGIC {
        return Err(format!("bad B3Pack magic in {}", path.display()));
    }
    let chunk_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if chunk_size == 0 {
        return Err("invalid zero chunk_size in B3Pack".into());
    }
    let entry_count = usize::try_from(u32::from_le_bytes(hdr[12..16].try_into().unwrap())).unwrap();
    let dir_offset = u64::from_le_bytes(hdr[16..24].try_into().unwrap());

    f.seek(SeekFrom::End(-i64::try_from(PACK_FOOTER_LEN).unwrap())).map_err(|e| format!("seek pack footer: {e}"))?;
    let mut ftr = [0u8; PACK_FOOTER_LEN];
    f.read_exact(&mut ftr).map_err(|e| format!("read pack footer: {e}"))?;
    let pack_root: B3Oid = ftr[0..32].try_into().unwrap();
    if &ftr[32..40] != PACK_END_MAGIC {
        return Err(format!("bad B3Pack end magic in {}", path.display()));
    }
    let trailer_offset = u64::from_le_bytes(ftr[40..48].try_into().unwrap());

    let expected_dir_len = u64::try_from(entry_count).unwrap().checked_mul(u64::try_from(PACK_DIR_ENTRY_LEN).unwrap()).ok_or("directory length overflow")?;
    if dir_offset < u64::try_from(PACK_HEADER_LEN).unwrap() || dir_offset.checked_add(expected_dir_len) != Some(trailer_offset) || trailer_offset >= file_len {
        return Err(format!("corrupt B3Pack directory bounds in {}", path.display()));
    }

    f.seek(SeekFrom::Start(dir_offset)).map_err(|e| format!("seek pack directory: {e}"))?;
    let mut dir_buf = vec![0u8; usize::try_from(expected_dir_len).unwrap()];
    f.read_exact(&mut dir_buf).map_err(|e| format!("read pack directory: {e}"))?;

    let mut entries = Vec::with_capacity(entry_count);
    let mut by_oid = HashMap::with_capacity(entry_count);
    for (idx, rec) in dir_buf.as_chunks::<PACK_DIR_ENTRY_LEN>().0.iter().enumerate() {
        let kind = B3Kind::from_u8(rec[0])?;
        let codec = rec[1];
        if codec != CODEC_RAW {
            return Err(format!("unsupported B3Pack codec {codec} in {}", path.display()));
        }
        let oid: B3Oid = rec[2..34].try_into().unwrap();
        let offset = u64::from_le_bytes(rec[34..42].try_into().unwrap());
        let raw_len = u64::from_le_bytes(rec[42..50].try_into().unwrap());
        let stored_len = u64::from_le_bytes(rec[50..58].try_into().unwrap());
        let end = offset.checked_add(stored_len).ok_or("entry offset overflow")?;
        if offset < u64::try_from(PACK_HEADER_LEN).unwrap() || end > dir_offset || raw_len != stored_len {
            return Err(format!("corrupt entry bounds for {} in {}", to_hex(&oid), path.display()));
        }
        entries.push(PackEntry { kind, codec, oid, offset, raw_len, stored_len });
        by_oid.insert(oid, idx);
    }

    Ok(PackIndex { pack_root, chunk_size, trailer_offset, entries, by_oid })
}

/// Read and verify a single object's payload from `path` at `entry`.
pub fn read_pack_entry(path: &Path, ctx: &ContextKeys, entry: &PackEntry) -> Result<Vec<u8>, String> {
    let mut f = File::open(path).map_err(|e| format!("open pack {}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(entry.offset)).map_err(|e| format!("seek pack entry: {e}"))?;
    let len = usize::try_from(entry.stored_len).map_err(|_| "object exceeds platform memory".to_string())?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|e| format!("read pack entry: {e}"))?;
    let actual = ctx.hash_object(entry.kind, &buf);
    if actual != entry.oid {
        return Err(format!("B3Pack object {} ({}) hash mismatch: computed {}", to_hex(&entry.oid), entry.kind.as_str(), to_hex(&actual)));
    }
    Ok(buf)
}

/// Full forensic audit of a `B3Pack` file: verifies every 64 KiB chunk hash, the chunk Merkle root,
/// and every object's canonical BLAKE3 OID — pinpointing exact corrupted chunks and object OIDs.
pub fn audit_pack(path: &Path, ctx: &ContextKeys) -> Result<PackAuditReport, String> {
    let raw = fs::read(path).map_err(|e| format!("read pack {}: {e}", path.display()))?;
    let idx = load_pack_index(path)?;
    let trailer_off = usize::try_from(idx.trailer_offset).unwrap();
    let chunk_size = usize::try_from(idx.chunk_size).unwrap();

    if trailer_off + 4 + PACK_FOOTER_LEN > raw.len() {
        return Err(format!("truncated chunk trailer in {}", path.display()));
    }
    let stored_chunk_count = usize::try_from(u32::from_le_bytes(raw[trailer_off..trailer_off + 4].try_into().unwrap())).unwrap();
    let expected_chunk_count = trailer_off.div_ceil(chunk_size).max(1);
    if stored_chunk_count != expected_chunk_count {
        return Err(format!("chunk count mismatch in {}: header {stored_chunk_count}, expected {expected_chunk_count}", path.display()));
    }
    let hashes_start = trailer_off + 4;
    let hashes_end = hashes_start + stored_chunk_count * 32;
    if hashes_end + PACK_FOOTER_LEN != raw.len() {
        return Err(format!("corrupt trailer length in {}", path.display()));
    }

    let mut stored_hashes: Vec<B3Oid> = Vec::with_capacity(stored_chunk_count);
    for &h in raw[hashes_start..hashes_end].as_chunks::<32>().0 {
        stored_hashes.push(h);
    }
    let recomputed_root_from_stored = compute_chunk_merkle_root(ctx, &stored_hashes);
    if recomputed_root_from_stored != idx.pack_root {
        return Err(format!(
            "pack_root Merkle mismatch in {}: footer {}, computed {}",
            path.display(),
            to_hex(&idx.pack_root),
            to_hex(&recomputed_root_from_stored)
        ));
    }

    let mut corrupted_chunks: Vec<u32> = Vec::new();
    for (ci, chunk_slice) in raw[..trailer_off].chunks(chunk_size).enumerate() {
        let actual = ctx.hash_pack_chunk(u64::try_from(ci).unwrap(), chunk_slice);
        if actual != stored_hashes[ci] {
            corrupted_chunks.push(u32::try_from(ci).unwrap());
        }
    }

    let mut corrupted_objects: Vec<(B3Kind, B3Oid, String)> = Vec::new();
    for e in &idx.entries {
        let start = usize::try_from(e.offset).unwrap();
        let end = start + usize::try_from(e.stored_len).unwrap();
        let actual = ctx.hash_object(e.kind, &raw[start..end]);
        if actual != e.oid {
            let start_chunk = u32::try_from(start / chunk_size).unwrap();
            let end_chunk = u32::try_from(end.saturating_sub(1) / chunk_size).unwrap();
            corrupted_objects.push((e.kind, e.oid, format!("computed {} (spans chunks {start_chunk}..={end_chunk})", to_hex(&actual))));
        }
    }

    Ok(PackAuditReport {
        pack_root: idx.pack_root,
        entries_checked: idx.entries.len(),
        chunks_checked: stored_chunk_count,
        corrupted_chunks,
        corrupted_objects,
    })
}
