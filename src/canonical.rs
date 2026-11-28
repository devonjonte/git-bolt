//! Unified canonical SHA-1-free BLAKE3 object model shared across Stages 1–3 and Stage 4 (`b3-only`).
//!
//! Zero dependency on `crate::git`, zero SHA-1 hashing, and zero signature-library dependency:
//! every blob (`b3_blob`), tree (`b3_tree`), commit (`b3_commit`), and annotated tag (`b3_tag`)
//! defined here produces identical bytes and 32-byte OIDs in Stages 1–3 and Stage 4.

use crate::hex::{decode_lower_hex, to_hex};
use blake3_servil_core::throughput::{TreeHasher, context_key};
use blake3_servil_core::{ContextKey, Mode, convenience, initialize};
use std::cmp::Ordering;

/// 32-byte canonical BLAKE3 object ID (`b3_blob`, `b3_tree`, `b3_commit`, or `b3_tag`).
pub type B3Oid = [u8; 32];
/// Content-addressed Stage 4 object tuple `(kind, oid, canonical_bytes)`.
pub type B3Object = (B3Kind, B3Oid, Vec<u8>);

pub const ZERO_B3: B3Oid = [0u8; 32];
pub const MAX_TREE_DEPTH: usize = 4_096;
pub const SMALL_BLOB_THRESHOLD: usize = 16_384;

// Disjoint BLAKE3_derive_key context strings (SPEC.md §1).
pub const CTX_FILE: &str = "git-bolt 2026-11-28 file";
pub const CTX_DIR: &str = "git-bolt 2026-11-28 directory";
pub const CTX_COMMIT: &str = "git-bolt 2026-11-28 commit";
pub const CTX_TAG: &str = "git-bolt 2026-11-28 tag";
pub const CTX_PACK_CHUNK: &str = "git-bolt 2026-11-28 pack-chunk";
pub const CTX_PACK_ROOT: &str = "git-bolt 2026-11-28 pack-root";
pub const CTX_INDEX: &str = "git-bolt 2026-11-28 index";
pub const CTX_AUDIT: &str = "git-bolt 2026-11-28 audit-log";
pub const CTX_MANIFEST: &str = "git-bolt 2026-11-28 manifest";
pub const CTX_LEGACY_MAP: &str = "git-bolt 2026-11-28 legacy-map";
pub const CTX_WITNESS: &str = "git-bolt 2026-11-28 witness";

pub const GITLINK_TAG_LEGACY_SHA1: u8 = 0x01;
pub const GITLINK_TAG_BLAKE3: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum B3Kind {
    Blob = 1,
    Tree = 2,
    Commit = 3,
    Tag = 4,
}

impl B3Kind {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            1 => Ok(Self::Blob),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Commit),
            4 => Ok(Self::Tag),
            _ => Err(format!("unknown b3 object kind tag {v}")),
        }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        match b {
            b"blob" => Ok(Self::Blob),
            b"tree" => Ok(Self::Tree),
            b"commit" => Ok(Self::Commit),
            b"tag" => Ok(Self::Tag),
            other => Err(format!("unknown object type {:?}", String::from_utf8_lossy(other))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }
}

/// Prepared BLAKE3 `ContextKey`s for all `git-bolt` roles (strictly single-threaded).
pub struct ContextKeys {
    pub file: ContextKey,
    pub dir: ContextKey,
    pub commit: ContextKey,
    pub tag: ContextKey,
    pub pack_chunk: ContextKey,
    pub pack_root: ContextKey,
    pub index: ContextKey,
    pub audit: ContextKey,
    pub manifest: ContextKey,
    pub legacy_map: ContextKey,
    pub witness: ContextKey,
}

impl Default for ContextKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextKeys {
    pub fn new() -> Self {
        initialize();
        Self {
            file: context_key(CTX_FILE),
            dir: context_key(CTX_DIR),
            commit: context_key(CTX_COMMIT),
            tag: context_key(CTX_TAG),
            pack_chunk: context_key(CTX_PACK_CHUNK),
            pack_root: context_key(CTX_PACK_ROOT),
            index: context_key(CTX_INDEX),
            audit: context_key(CTX_AUDIT),
            manifest: context_key(CTX_MANIFEST),
            legacy_map: context_key(CTX_LEGACY_MAP),
            witness: context_key(CTX_WITNESS),
        }
    }

    #[inline]
    pub fn hash_file(&self, bytes: &[u8]) -> B3Oid {
        if bytes.len() <= SMALL_BLOB_THRESHOLD {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).on_this_core().hash(bytes).as_bytes()
        } else {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).hash(bytes).as_bytes()
        }
    }

    #[inline]
    pub fn hash_dir(&self, encoded: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.dir), encoded).as_bytes()
    }

    #[inline]
    pub fn hash_commit(&self, canonical_commit: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.commit), canonical_commit).as_bytes()
    }

    #[inline]
    pub fn hash_tag(&self, canonical_tag: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.tag), canonical_tag).as_bytes()
    }

    #[inline]
    pub fn hash_object(&self, kind: B3Kind, raw: &[u8]) -> B3Oid {
        match kind {
            B3Kind::Blob => self.hash_file(raw),
            B3Kind::Tree => self.hash_dir(raw),
            B3Kind::Commit => self.hash_commit(raw),
            B3Kind::Tag => self.hash_tag(raw),
        }
    }

    #[inline]
    pub fn hash_pack_chunk(&self, chunk_index: u64, slice: &[u8]) -> B3Oid {
        if slice.len() <= SMALL_BLOB_THRESHOLD {
            let mut h = convenience::Hasher::new(Mode::DeriveKeyWith(&self.pack_chunk), None);
            h.update(&chunk_index.to_le_bytes());
            h.update(slice);
            *h.finalize().as_bytes()
        } else {
            let mut tmp = Vec::with_capacity(8 + slice.len());
            tmp.extend_from_slice(&chunk_index.to_le_bytes());
            tmp.extend_from_slice(slice);
            *TreeHasher::new(Mode::DeriveKeyWith(&self.pack_chunk)).hash(&tmp).as_bytes()
        }
    }

    #[inline]
    pub fn hash_pack_node(&self, level: u32, left: &B3Oid, right: Option<&B3Oid>) -> B3Oid {
        let mut h = convenience::Hasher::new(Mode::DeriveKeyWith(&self.pack_root), None);
        h.update(&level.to_le_bytes());
        h.update(left);
        match right {
            Some(r) => {
                h.update(&[2u8]);
                h.update(r);
            }
            None => {
                h.update(&[1u8]);
            }
        }
        *h.finalize().as_bytes()
    }

    #[inline]
    pub fn hash_index(&self, payload: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.index), payload).as_bytes()
    }

    #[inline]
    pub fn hash_audit(&self, payload: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.audit), payload).as_bytes()
    }

    #[inline]
    pub fn hash_manifest(&self, payload: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.manifest), payload).as_bytes()
    }

    #[inline]
    pub fn hash_legacy_map(&self, payload: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.legacy_map), payload).as_bytes()
    }

    #[inline]
    pub fn hash_witness(&self, payload: &[u8]) -> B3Oid {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.witness), payload).as_bytes()
    }
}

/// Compute the deterministic binary BLAKE3 Merkle root over `chunk_hashes`.
pub fn compute_chunk_merkle_root(ctx: &ContextKeys, chunk_hashes: &[B3Oid]) -> B3Oid {
    if chunk_hashes.is_empty() {
        return ctx.hash_pack_node(0, &ZERO_B3, None);
    }
    let mut cur: Vec<B3Oid> = chunk_hashes.to_vec();
    let mut level = 1u32;
    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        for pair in cur.chunks(2) {
            if pair.len() == 2 {
                next.push(ctx.hash_pack_node(level, &pair[0], Some(&pair[1])));
            } else {
                next.push(ctx.hash_pack_node(level, &pair[0], None));
            }
        }
        cur = next;
        level += 1;
    }
    ctx.hash_pack_node(0, &cur[0], None)
}

/// Strip ASCII/Unicode control and bidirectional formatting characters before terminal output.
pub fn sanitize_for_tty(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let is_bidi = matches!(ch, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if ch.is_control() || is_bidi {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Split raw commit/tag bytes into `(header_bytes, Some(body_bytes))` when `\n\n` is present,
/// or `(raw, None)` otherwise.
pub fn split_header_body(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match raw.windows(2).position(|w| w == b"\n\n") {
        Some(pos) => (&raw[..pos], Some(&raw[pos + 2..])),
        None => (raw, None),
    }
}

/// Validate and canonicalize an octal Git tree mode string (stripping leading zeros: `040000` -> `40000`).
pub fn canonicalize_mode(raw: &[u8]) -> Result<(Vec<u8>, u32), String> {
    if raw.is_empty() || !raw.iter().all(|&b| matches!(b, b'0'..=b'7')) {
        return Err(format!("malformed tree mode {:?}", String::from_utf8_lossy(raw)));
    }
    let val = u32::from_str_radix(std::str::from_utf8(raw).unwrap(), 8).map_err(|_| "tree mode overflow".to_string())?;
    let trimmed = raw.iter().position(|&b| b != b'0').map(|i| &raw[i..]).unwrap_or(b"0");
    Ok((trimmed.to_vec(), val))
}

/// Validate a single tree entry filename (non-empty, not `.` or `..`, no `/` or NUL).
pub fn validate_tree_entry_name(name: &[u8]) -> Result<(), String> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(format!("invalid tree entry name {:?}", String::from_utf8_lossy(name)));
    }
    Ok(())
}

/// Canonical Git tree sort comparator (directories sort as if suffixed with `/`).
pub fn git_tree_name_cmp(a_name: &[u8], a_is_dir: bool, b_name: &[u8], b_is_dir: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {
            let ca = a_name.get(min_len).copied().or(if a_is_dir { Some(b'/') } else { None });
            let cb = b_name.get(min_len).copied().or(if b_is_dir { Some(b'/') } else { None });
            match (ca, cb) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(x), Some(y)) => x.cmp(&y),
            }
        }
        other => other,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitlinkTarget {
    LegacySha1([u8; 20]),
    Blake3(B3Oid),
}

impl GitlinkTarget {
    pub fn write_tagged(&self, dst: &mut Vec<u8>) {
        match self {
            Self::LegacySha1(sha1) => {
                dst.push(GITLINK_TAG_LEGACY_SHA1);
                dst.extend_from_slice(sha1);
            }
            Self::Blake3(b3) => {
                dst.push(GITLINK_TAG_BLAKE3);
                dst.extend_from_slice(b3);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalTreeTarget {
    Blob(B3Oid),
    Tree(B3Oid),
    Gitlink(GitlinkTarget),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTreeEntry {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub target: CanonicalTreeTarget,
}

impl CanonicalTreeEntry {
    pub fn is_dir(&self) -> bool {
        self.mode_val == 0o040000
    }

    pub fn is_gitlink(&self) -> bool {
        self.mode_val == 0o160000
    }

    pub fn write_prefix(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.mode);
        dst.push(b' ');
        dst.extend_from_slice(&self.name);
        dst.push(0);
    }
}

/// Encode canonical sorted tree entries into the exact byte format hashed by `CTX_DIR`
/// and stored directly in Stage 4 (`b3-only`) tree objects.
pub fn encode_canonical_tree(entries: &[CanonicalTreeEntry]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 48);
    for (idx, e) in entries.iter().enumerate() {
        validate_tree_entry_name(&e.name)?;
        if idx > 0 {
            let prev = &entries[idx - 1];
            if prev.name == e.name {
                return Err(format!("duplicate tree entry {:?}", String::from_utf8_lossy(&e.name)));
            }
            if git_tree_name_cmp(&prev.name, prev.is_dir(), &e.name, e.is_dir()) != Ordering::Less {
                return Err(format!("unsorted tree entries: {:?} >= {:?}", String::from_utf8_lossy(&prev.name), String::from_utf8_lossy(&e.name)));
            }
        }
        e.write_prefix(&mut out);
        match e.target {
            CanonicalTreeTarget::Blob(oid) | CanonicalTreeTarget::Tree(oid) => out.extend_from_slice(&oid),
            CanonicalTreeTarget::Gitlink(g) => g.write_tagged(&mut out),
        }
    }
    Ok(out)
}

/// Strictly parse canonical Stage 4 tree bytes (`SPEC.md §3.2`).
pub fn parse_canonical_tree(raw: &[u8]) -> Result<Vec<CanonicalTreeEntry>, String> {
    let mut entries: Vec<CanonicalTreeEntry> = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        let Some(sp) = raw[off..].iter().position(|&b| b == b' ') else {
            return Err("malformed canonical tree: missing space after mode".into());
        };
        let raw_mode = &raw[off..off + sp];
        let (canon_mode, mode_val) = canonicalize_mode(raw_mode)?;
        if canon_mode.as_slice() != raw_mode {
            return Err(format!("non-canonical leading-zero mode {:?} in canonical tree", String::from_utf8_lossy(raw_mode)));
        }
        let name_start = off + sp + 1;
        let Some(nul) = raw[name_start..].iter().position(|&b| b == 0) else {
            return Err("malformed canonical tree: missing NUL after name".into());
        };
        let name = &raw[name_start..name_start + nul];
        validate_tree_entry_name(name)?;
        let val_start = name_start + nul + 1;
        let (target, next_off) = if mode_val == 0o160000 {
            if val_start >= raw.len() {
                return Err("malformed canonical tree: truncated gitlink tag".into());
            }
            match raw[val_start] {
                GITLINK_TAG_LEGACY_SHA1 => {
                    if val_start + 1 + 20 > raw.len() {
                        return Err("malformed canonical tree: truncated legacy sha1 gitlink".into());
                    }
                    let sha1: [u8; 20] = raw[val_start + 1..val_start + 21].try_into().unwrap();
                    (CanonicalTreeTarget::Gitlink(GitlinkTarget::LegacySha1(sha1)), val_start + 21)
                }
                GITLINK_TAG_BLAKE3 => {
                    if val_start + 1 + 32 > raw.len() {
                        return Err("malformed canonical tree: truncated blake3 gitlink".into());
                    }
                    let b3: B3Oid = raw[val_start + 1..val_start + 33].try_into().unwrap();
                    (CanonicalTreeTarget::Gitlink(GitlinkTarget::Blake3(b3)), val_start + 33)
                }
                other => return Err(format!("unknown gitlink tag 0x{other:02x} in canonical tree")),
            }
        } else {
            if val_start + 32 > raw.len() {
                return Err("malformed canonical tree: truncated 32-byte blake3 oid".into());
            }
            let oid: B3Oid = raw[val_start..val_start + 32].try_into().unwrap();
            let t = if mode_val == 0o040000 { CanonicalTreeTarget::Tree(oid) } else { CanonicalTreeTarget::Blob(oid) };
            (t, val_start + 32)
        };
        let entry = CanonicalTreeEntry { mode: canon_mode, mode_val, name: name.to_vec(), target };
        if let Some(prev) = entries.last() {
            if prev.name == entry.name {
                return Err(format!("duplicate entry {:?} in canonical tree", String::from_utf8_lossy(&entry.name)));
            }
            if git_tree_name_cmp(&prev.name, prev.is_dir(), &entry.name, entry.is_dir()) != Ordering::Less {
                return Err("unsorted entries in canonical tree".into());
            }
        }
        entries.push(entry);
        off = next_off;
    }
    Ok(entries)
}

fn is_stripped_commit_header(line: &[u8]) -> bool {
    line.starts_with(b"tree ")
        || line.starts_with(b"parent ")
        || line.starts_with(b"bolt-tree ")
        || line.starts_with(b"bolt-parent ")
        || line.starts_with(b"bolt-gitlink ")
        || line.starts_with(b"signet-tree ")
        || line.starts_with(b"signet-parent ")
        || line.starts_with(b"gpgsig ")
        || line.starts_with(b"gpgsig-sha256 ")
}

/// Construct the canonical SHA-1-free, witness-free `CanonicalCommit` bytes (`SPEC.md §3.3`)
/// from `tree_b3`, ordered `parent_b3s`, and any raw commit (stock Git or Stage 4 native).
pub fn build_canonical_commit(tree_b3: &B3Oid, parent_b3s: &[B3Oid], raw_commit: &[u8]) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);
    let mut out = Vec::with_capacity(raw_commit.len() + 64 * (1 + parent_b3s.len()));
    out.extend_from_slice(b"tree ");
    out.extend_from_slice(to_hex(tree_b3).as_bytes());
    out.push(b'\n');
    for p in parent_b3s {
        out.extend_from_slice(b"parent ");
        out.extend_from_slice(to_hex(p).as_bytes());
        out.push(b'\n');
    }
    let mut skipping_cont = false;
    let mut kept_any = false;
    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            if skipping_cont {
                continue;
            }
            out.extend_from_slice(line);
            out.push(b'\n');
            kept_any = true;
            continue;
        }
        if is_stripped_commit_header(line) {
            skipping_cont = true;
            continue;
        }
        skipping_cont = false;
        out.extend_from_slice(line);
        out.push(b'\n');
        kept_any = true;
    }
    if let Some(body) = body_opt {
        out.push(b'\n');
        out.extend_from_slice(body);
    } else if (kept_any || !parent_b3s.is_empty()) && out.ends_with(b"\n") {
        out.pop();
    }
    out
}

/// Strictly parse a Stage 4 `CanonicalCommit` object (`SPEC.md §3.3`), returning `(tree_b3, parent_b3s)`.
pub fn parse_canonical_commit(raw: &[u8]) -> Result<(B3Oid, Vec<B3Oid>), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut lines = header_bytes.split(|&b| b == b'\n');
    let first = lines.next().ok_or_else(|| "empty canonical commit".to_string())?;
    let tree_rest = first.strip_prefix(b"tree ").ok_or_else(|| "canonical commit must begin with tree header".to_string())?;
    let tree_s = std::str::from_utf8(tree_rest).map_err(|_| "non-UTF-8 canonical tree oid".to_string())?;
    let tree = decode_lower_hex::<32>(tree_s)?;

    let mut parents = Vec::new();
    let mut parents_done = false;
    for line in lines {
        if line.starts_with(b"tree ") {
            return Err("canonical commit has duplicate tree headers".into());
        }
        if let Some(rest) = line.strip_prefix(b"parent ") {
            if parents_done {
                return Err("canonical commit has non-contiguous parent header".into());
            }
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 canonical parent oid".to_string())?;
            parents.push(decode_lower_hex::<32>(s)?);
        } else {
            if !line.starts_with(b" ") && is_stripped_commit_header(line) {
                return Err("canonical commit contains forbidden legacy/witness header".into());
            }
            parents_done = true;
        }
    }
    Ok((tree, parents))
}

/// Extract an opaque `gpgsig` header block (if any) from a raw Git commit so Stage 3 -> Stage 4
/// cutover can preserve existing GPG/SSH/BLINCS signatures verbatim as detached generic witnesses.
pub fn extract_raw_gpgsig(raw_commit: &[u8]) -> Option<Vec<u8>> {
    let (header_bytes, _) = split_header_body(raw_commit);
    let lines: Vec<&[u8]> = header_bytes.split(|&b| b == b'\n').collect();
    let mut i = 0usize;
    while i < lines.len() {
        if let Some(rest) = lines[i].strip_prefix(b"gpgsig ") {
            let mut out = Vec::new();
            out.extend_from_slice(rest);
            out.push(b'\n');
            i += 1;
            while i < lines.len() && lines[i].starts_with(b" ") {
                out.extend_from_slice(&lines[i][1..]);
                out.push(b'\n');
                i += 1;
            }
            return Some(out);
        }
        i += 1;
    }
    None
}

/// Split a raw annotated tag into `(body_without_trailing_pem_signature, optional_signature_bytes)`.
pub fn split_tag_trailing_sig(raw_tag: &[u8]) -> (&[u8], Option<&[u8]>) {
    let (header_bytes, Some(body)) = split_header_body(raw_tag) else {
        return (raw_tag, None);
    };
    let body_start = header_bytes.len() + 2;
    let mut off = 0usize;
    while off < body.len() {
        let rest = &body[off..];
        if rest.starts_with(b"-----BEGIN PGP SIGNATURE-----")
            || rest.starts_with(b"-----BEGIN SSH SIGNATURE-----")
            || rest.starts_with(b"-----BEGIN SIGNED MESSAGE-----")
        {
            return (&raw_tag[..body_start + off], Some(rest));
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => off += nl + 1,
            None => break,
        }
    }
    (raw_tag, None)
}

/// Construct the canonical SHA-1-free, witness-free `CanonicalTag` bytes (`SPEC.md §3.4`).
pub fn build_canonical_tag(target_b3: &B3Oid, raw_tag_without_sig: &[u8]) -> Result<Vec<u8>, String> {
    let (header_bytes, body_opt) = split_header_body(raw_tag_without_sig);
    let mut out = Vec::with_capacity(raw_tag_without_sig.len() + 32);
    out.extend_from_slice(b"object ");
    out.extend_from_slice(to_hex(target_b3).as_bytes());
    out.push(b'\n');

    let mut saw_object = false;
    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b"object ") {
            if saw_object {
                return Err("tag has duplicate object headers".into());
            }
            saw_object = true;
            continue;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    if !saw_object {
        return Err("tag missing object header".into());
    }
    if let Some(body) = body_opt {
        out.push(b'\n');
        out.extend_from_slice(body);
    } else if out.ends_with(b"\n") {
        out.pop();
    }
    Ok(out)
}

/// Strictly parse a Stage 4 `CanonicalTag` object (`SPEC.md §3.4`), returning `(target_b3, target_kind, tag_name)`.
pub fn parse_canonical_tag(raw: &[u8]) -> Result<(B3Oid, B3Kind, String), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut target: Option<B3Oid> = None;
    let mut kind: Option<B3Kind> = None;
    let mut tag_name: Option<String> = None;
    for line in header_bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"object ") {
            if target.is_some() {
                return Err("canonical tag has duplicate object headers".into());
            }
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 canonical tag object oid".to_string())?;
            target = Some(decode_lower_hex::<32>(s)?);
        } else if let Some(rest) = line.strip_prefix(b"type ") {
            if kind.is_some() {
                return Err("canonical tag has duplicate type headers".into());
            }
            kind = Some(B3Kind::from_bytes(rest)?);
        } else if let Some(rest) = line.strip_prefix(b"tag ") {
            if tag_name.is_some() {
                return Err("canonical tag has duplicate tag headers".into());
            }
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 canonical tag name".to_string())?;
            tag_name = Some(s.to_owned());
        }
    }
    Ok((
        target.ok_or("canonical tag missing object header")?,
        kind.ok_or("canonical tag missing type header")?,
        tag_name.ok_or("canonical tag missing tag header")?,
    ))
}
