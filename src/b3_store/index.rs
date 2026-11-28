//! Stage 4 (`b3-only`) working-tree dircache (`B3Index` v1, `BOLTIX01`, `SPEC.md §6.4`).
//!
//! Checksummed with BLAKE3 (`CTX_INDEX`), hashing modified files directly with `blake3-servil-core`
//! (zero SHA-1 / SHA1DC!). Builds canonical sorted `CanonicalTree` hierarchies directly from index
//! entries and checks out verified `b3_tree` snapshots to the working tree.

use crate::canonical::{
    B3Kind, B3Object, B3Oid, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, encode_canonical_tree, git_tree_name_cmp, parse_canonical_tree,
};
use crate::hex::to_hex;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const INDEX_MAGIC: &[u8; 8] = b"BOLTIX01";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub path: String,
    pub mode: u32,
    pub mtime_sec: u64,
    pub mtime_ns: u32,
    pub size: u64,
    pub oid: B3Oid,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct B3Index {
    pub entries: BTreeMap<String, IndexEntry>,
}

impl B3Index {
    pub fn load(path: &Path, ctx: &ContextKeys) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read(path).map_err(|e| format!("read B3Index {}: {e}", path.display()))?;
        if raw.len() < 8 + 4 + 32 {
            return Err(format!("truncated B3Index {}", path.display()));
        }
        if &raw[..8] != INDEX_MAGIC {
            return Err(format!("bad B3Index magic in {}", path.display()));
        }
        let body = &raw[..raw.len() - 32];
        let stored_sum: B3Oid = raw[raw.len() - 32..].try_into().unwrap();
        let actual_sum = ctx.hash_index(body);
        if actual_sum != stored_sum {
            return Err(format!("B3Index checksum mismatch: stored {}, computed {}", to_hex(&stored_sum), to_hex(&actual_sum)));
        }
        let count = usize::try_from(u32::from_le_bytes(body[8..12].try_into().unwrap())).unwrap();
        let mut off = 12usize;
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            if off + 4 + 8 + 4 + 8 + 32 + 4 > body.len() {
                return Err("truncated B3Index entry".into());
            }
            let mode = u32::from_le_bytes(body[off..off + 4].try_into().unwrap());
            let mtime_sec = u64::from_le_bytes(body[off + 4..off + 12].try_into().unwrap());
            let mtime_ns = u32::from_le_bytes(body[off + 12..off + 16].try_into().unwrap());
            let size = u64::from_le_bytes(body[off + 16..off + 24].try_into().unwrap());
            let oid: B3Oid = body[off + 24..off + 56].try_into().unwrap();
            let plen = usize::try_from(u32::from_le_bytes(body[off + 56..off + 60].try_into().unwrap())).unwrap();
            off += 60;
            if off + plen > body.len() {
                return Err("truncated B3Index entry path".into());
            }
            let pstr = std::str::from_utf8(&body[off..off + plen]).map_err(|_| "non-UTF-8 path in B3Index".to_string())?.to_owned();
            off += plen;
            entries.insert(pstr.clone(), IndexEntry { path: pstr, mode, mtime_sec, mtime_ns, size, oid });
        }
        if off != body.len() {
            return Err("trailing bytes in B3Index".into());
        }
        Ok(Self { entries })
    }

    pub fn save(&self, path: &Path, ctx: &ContextKeys) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create index dir: {e}"))?;
        }
        let mut buf = Vec::with_capacity(12 + self.entries.len() * 80 + 32);
        buf.extend_from_slice(INDEX_MAGIC);
        buf.extend_from_slice(&u32::try_from(self.entries.len()).unwrap().to_le_bytes());
        for e in self.entries.values() {
            buf.extend_from_slice(&e.mode.to_le_bytes());
            buf.extend_from_slice(&e.mtime_sec.to_le_bytes());
            buf.extend_from_slice(&e.mtime_ns.to_le_bytes());
            buf.extend_from_slice(&e.size.to_le_bytes());
            buf.extend_from_slice(&e.oid);
            let pb = e.path.as_bytes();
            buf.extend_from_slice(&u32::try_from(pb.len()).unwrap().to_le_bytes());
            buf.extend_from_slice(pb);
        }
        let checksum = ctx.hash_index(&buf);
        buf.extend_from_slice(&checksum);

        let tmp = path.with_extension(format!("b3.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create tmp index: {e}"))?;
        if let Err(e) = f.write_all(&buf) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write tmp index: {e}"));
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("install B3Index: {e}")
        })?;
        Ok(())
    }
}

pub fn stat_file_meta(path: &Path) -> Result<(u32, u64, u32, u64), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let mode = if meta.file_type().is_symlink() {
        0o120000
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o111) != 0 { 0o100755 } else { 0o100644 }
        }
        #[cfg(not(unix))]
        {
            0o100644
        }
    };
    let (sec, ns) = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| (d.as_secs(), d.subsec_nanos())).unwrap_or((0, 0));
    Ok((mode, sec, ns, meta.len()))
}

pub fn read_worktree_entry_bytes(path: &Path, mode: u32) -> Result<Vec<u8>, String> {
    if mode == 0o120000 {
        let target = fs::read_link(path).map_err(|e| format!("readlink {}: {e}", path.display()))?;
        Ok(target.as_os_str().as_encoded_bytes().to_vec())
    } else {
        fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
    }
}

/// Build a nested hierarchy of canonical Stage 4 `Tree` objects from flat `B3Index` entries,
/// returning `(root_tree_b3, all_tree_objects)`.
pub fn build_trees_from_index(ctx: &ContextKeys, index: &B3Index) -> Result<(B3Oid, Vec<B3Object>), String> {
    enum Node {
        File { mode: u32, oid: B3Oid },
        Dir(HashMap<String, Node>),
    }

    let mut root: HashMap<String, Node> = HashMap::new();
    for entry in index.entries.values() {
        let parts: Vec<&str> = entry.path.split('/').collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
            return Err(format!("invalid index path {:?}", entry.path));
        }
        let mut cur = &mut root;
        for dir in &parts[..parts.len() - 1] {
            let slot = cur.entry((*dir).to_owned()).or_insert_with(|| Node::Dir(HashMap::new()));
            match slot {
                Node::Dir(sub) => cur = sub,
                Node::File { .. } => return Err(format!("file/directory path conflict at {dir:?}")),
            }
        }
        let leaf = parts[parts.len() - 1].to_owned();
        cur.insert(leaf, Node::File { mode: entry.mode, oid: entry.oid });
    }

    fn emit_dir(ctx: &ContextKeys, map: &HashMap<String, Node>, out_objs: &mut Vec<(B3Kind, B3Oid, Vec<u8>)>) -> Result<B3Oid, String> {
        let mut entries: Vec<CanonicalTreeEntry> = Vec::with_capacity(map.len());
        for (name, node) in map {
            match node {
                Node::File { mode, oid } => {
                    let mode_bytes = format!("{mode:o}").into_bytes();
                    entries.push(CanonicalTreeEntry {
                        mode: mode_bytes,
                        mode_val: *mode,
                        name: name.as_bytes().to_vec(),
                        target: CanonicalTreeTarget::Blob(*oid),
                    });
                }
                Node::Dir(sub) => {
                    let sub_oid = emit_dir(ctx, sub, out_objs)?;
                    entries.push(CanonicalTreeEntry {
                        mode: b"40000".to_vec(),
                        mode_val: 0o040000,
                        name: name.as_bytes().to_vec(),
                        target: CanonicalTreeTarget::Tree(sub_oid),
                    });
                }
            }
        }
        entries.sort_by(|a, b| git_tree_name_cmp(&a.name, a.is_dir(), &b.name, b.is_dir()));
        let raw = encode_canonical_tree(&entries)?;
        let oid = ctx.hash_dir(&raw);
        out_objs.push((B3Kind::Tree, oid, raw));
        Ok(oid)
    }

    let mut objs = Vec::new();
    let root_oid = emit_dir(ctx, &root, &mut objs)?;
    Ok((root_oid, objs))
}

/// Flatten a canonical `b3_tree` into `(relative_path -> (mode, b3_blob_oid))` for status/checkout/index sync.
pub fn flatten_tree<F>(read_obj: &F, root_tree: &B3Oid) -> Result<BTreeMap<String, (u32, B3Oid)>, String>
where
    F: Fn(&B3Oid) -> Result<(B3Kind, Vec<u8>), String>,
{
    let mut out = BTreeMap::new();
    let mut stack: Vec<(String, B3Oid)> = vec![(String::new(), *root_tree)];
    while let Some((prefix, tree_oid)) = stack.pop() {
        let (kind, raw) = read_obj(&tree_oid)?;
        if kind != B3Kind::Tree {
            return Err(format!("expected tree, got {}", kind.as_str()));
        }
        for e in parse_canonical_tree(&raw)? {
            let name = std::str::from_utf8(&e.name).map_err(|_| "non-UTF-8 tree entry name".to_string())?;
            let rel = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
            match e.target {
                CanonicalTreeTarget::Tree(sub) => stack.push((rel, sub)),
                CanonicalTreeTarget::Blob(blob) => {
                    out.insert(rel, (e.mode_val, blob));
                }
                CanonicalTreeTarget::Gitlink(_) => {}
            }
        }
    }
    Ok(out)
}

/// Write a checked-out file to `work_tree/rel_path` with canonical mode (`100644`/`100755`/`120000`).
pub fn write_worktree_file(work_tree: &Path, rel_path: &str, mode: u32, bytes: &[u8]) -> Result<(), String> {
    let dest = work_tree.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(&dest);
    if mode == 0o120000 {
        #[cfg(unix)]
        {
            let target = std::str::from_utf8(bytes).map_err(|_| "non-UTF-8 symlink target".to_string())?;
            std::os::unix::fs::symlink(target, &dest).map_err(|e| format!("symlink {}: {e}", dest.display()))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = File::create(&dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
            f.write_all(bytes).map_err(|e| format!("write {}: {e}", dest.display()))?;
        }
    } else {
        let mut f = File::create(&dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
        f.write_all(bytes).map_err(|e| format!("write {}: {e}", dest.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = if mode == 0o100755 { 0o755 } else { 0o644 };
            fs::set_permissions(&dest, fs::Permissions::from_mode(perm)).map_err(|e| format!("chmod {}: {e}", dest.display()))?;
        }
    }
    Ok(())
}
