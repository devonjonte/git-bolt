//! Pure Stage 4 (`b3-only` mode) BLAKE3-native Git engine.
//!
//! Structural invariant (enforced by `tools/counts.py`):
//! - ZERO imports of `crate::git`, ZERO invocations of stock `git`, ZERO SHA-1 hashing code!
//! - Sets `core.repositoryformatversion = 1` + `extensions.objectFormat = blake3` in `.git/config`
//!   so legacy stock Git fails closed immediately without touching or corrupting a single file.

pub mod audit;
pub mod index;
pub mod ops;
pub mod pack;
pub mod wire;
pub mod witness;

use crate::b3_store::audit::{LegacySha1Map, append_audit_entry};
use crate::b3_store::pack::{PackEntry, PackIndex, load_pack_index, read_pack_entry, read_pack_entry_from_file, write_b3pack_file};
use crate::canonical::{B3Kind, B3Oid, ContextKeys, ZERO_B3};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const B3_CONFIG_MARKER: &str = "\
[core]
\trepositoryformatversion = 1
\tfilemode = true
\tbare = false
[extensions]
\tobjectFormat = blake3
";

/// Detect whether `dir` (or any ancestor) is a Stage 4 `b3-only` repository (`extensions.objectFormat = blake3`).
pub fn find_b3_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(start).ok()?;
    loop {
        if is_b3_repo_dir(&cur) {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

pub fn is_b3_repo_dir(dir: &Path) -> bool {
    let cfg = dir.join(".git").join("config");
    let Ok(text) = fs::read_to_string(&cfg) else {
        return false;
    };
    text.lines().any(|l| l.trim().eq_ignore_ascii_case("objectformat = blake3"))
}

/// Pure Stage 4 (`b3-only`) repository handle — zero SHA-1, zero stock `git` subprocesses.
pub struct B3Repo {
    pub work_tree: PathBuf,
    pub git_dir: PathBuf,
    pub bolt_dir: PathBuf,
    pub ctx: ContextKeys,
    /// Loaded packs in deterministic sorted order.
    pub packs: Vec<(PathBuf, PackIndex)>,
    /// Lookup from `B3Oid` -> `(pack_vec_index, entry_index)`.
    pub obj_map: HashMap<B3Oid, (usize, usize)>,
}

impl B3Repo {
    /// Initialize a brand-new empty Stage 4 (`b3-only`) repository at `dir`.
    pub fn init(dir: &Path) -> Result<Self, String> {
        let git_dir = dir.join(".git");
        let bolt_dir = git_dir.join("bolt");
        fs::create_dir_all(bolt_dir.join("packs")).map_err(|e| format!("create packs dir: {e}"))?;
        fs::create_dir_all(bolt_dir.join("witnesses")).map_err(|e| format!("create witnesses dir: {e}"))?;
        fs::create_dir_all(bolt_dir.join("quarantine")).map_err(|e| format!("create quarantine dir: {e}"))?;
        fs::create_dir_all(git_dir.join("objects")).map_err(|e| format!("create objects marker dir: {e}"))?;
        fs::create_dir_all(git_dir.join("refs").join("heads")).map_err(|e| format!("create refs/heads: {e}"))?;
        fs::create_dir_all(git_dir.join("refs").join("tags")).map_err(|e| format!("create refs/tags: {e}"))?;
        fs::create_dir_all(git_dir.join("refs").join("remotes")).map_err(|e| format!("create refs/remotes: {e}"))?;

        fs::write(git_dir.join("config"), B3_CONFIG_MARKER).map_err(|e| format!("write .git/config: {e}"))?;
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| format!("write HEAD: {e}"))?;

        Self::open(dir)
    }

    /// Open an existing Stage 4 (`b3-only`) repository at `dir` (or searching upward).
    pub fn open(dir: &Path) -> Result<Self, String> {
        let root = find_b3_repo_root(dir).ok_or_else(|| format!("{} is not inside a git-bolt Stage 4 (b3-only) repository", dir.display()))?;
        let git_dir = root.join(".git");
        let bolt_dir = git_dir.join("bolt");
        let mut repo = Self { work_tree: root, git_dir, bolt_dir, ctx: ContextKeys::new(), packs: Vec::new(), obj_map: HashMap::new() };
        repo.reload_packs()?;
        Ok(repo)
    }

    pub fn packs_dir(&self) -> PathBuf {
        self.bolt_dir.join("packs")
    }

    pub fn witnesses_dir(&self) -> PathBuf {
        self.bolt_dir.join("witnesses")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.bolt_dir.join("quarantine")
    }

    pub fn index_path(&self) -> PathBuf {
        self.bolt_dir.join("index.b3")
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.bolt_dir.join("audit.log")
    }

    pub fn legacy_map_path(&self) -> PathBuf {
        self.bolt_dir.join("legacy-sha1.map")
    }

    /// Reload all `packs/*.b3pk` indices cleanly.
    pub fn reload_packs(&mut self) -> Result<(), String> {
        self.packs.clear();
        self.obj_map.clear();
        let pdir = self.packs_dir();
        if !pdir.exists() {
            return Ok(());
        }
        let mut paths: Vec<PathBuf> = fs::read_dir(&pdir)
            .map_err(|e| format!("read packs dir: {e}"))?
            .filter_map(|r| r.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("b3pk"))
            .collect();
        paths.sort();
        for p in paths {
            let idx = load_pack_index(&p)?;
            let pack_idx = self.packs.len();
            for (ei, e) in idx.entries.iter().enumerate() {
                self.obj_map.entry(e.oid).or_insert((pack_idx, ei));
            }
            self.packs.push((p, idx));
        }
        Ok(())
    }

    pub fn has_object(&self, oid: &B3Oid) -> bool {
        self.obj_map.contains_key(oid)
    }

    pub fn read_object(&self, oid: &B3Oid) -> Result<(B3Kind, Vec<u8>), String> {
        let &(pack_idx, entry_idx) = self.obj_map.get(oid).ok_or_else(|| format!("missing b3 object {}", to_hex(oid)))?;
        let (path, idx) = &self.packs[pack_idx];
        let entry: &PackEntry = &idx.entries[entry_idx];
        let bytes = read_pack_entry(path, &self.ctx, entry)?;
        Ok((entry.kind, bytes))
    }

    /// Read an object reusing caller-held open pack handles (eliminates per-object open/close syscalls).
    pub fn read_object_cached(&self, oid: &B3Oid, open_files: &mut HashMap<usize, File>) -> Result<(B3Kind, Vec<u8>), String> {
        let &(pack_idx, entry_idx) = self.obj_map.get(oid).ok_or_else(|| format!("missing b3 object {}", to_hex(oid)))?;
        let (path, idx) = &self.packs[pack_idx];
        let entry: &PackEntry = &idx.entries[entry_idx];
        let f = match open_files.entry(pack_idx) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => {
                let opened = File::open(path).map_err(|e| format!("open pack {}: {e}", path.display()))?;
                v.insert(opened)
            }
        };
        let bytes = read_pack_entry_from_file(f, &self.ctx, entry)?;
        Ok((entry.kind, bytes))
    }

    /// Persist a batch of new objects into an immutable `B3Pack` file and refresh the index.
    pub fn write_objects_pack(&mut self, objects: &[(B3Kind, B3Oid, Vec<u8>)]) -> Result<Option<B3Oid>, String> {
        let fresh: Vec<(B3Kind, B3Oid, Vec<u8>)> = objects.iter().filter(|(_, oid, _)| !self.has_object(oid)).cloned().collect();
        if fresh.is_empty() {
            return Ok(None);
        }
        let (root, _) = write_b3pack_file(&self.packs_dir(), &self.ctx, &fresh)?;
        self.reload_packs()?;
        Ok(Some(root))
    }

    /// Install raw verified `B3Pack` bytes received over `b3-wire`.
    pub fn install_verified_pack(&mut self, pack_root: &B3Oid, pack_bytes: &[u8]) -> Result<PathBuf, String> {
        let pdir = self.packs_dir();
        fs::create_dir_all(&pdir).map_err(|e| format!("create packs dir: {e}"))?;
        let final_path = pdir.join(format!("{}.b3pk", to_hex(pack_root)));
        if !final_path.exists() {
            let tmp = pdir.join(format!(".{}.{}.tmp", to_hex(pack_root), std::process::id()));
            let _ = fs::remove_file(&tmp);
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create tmp pack: {e}"))?;
            if let Err(e) = f.write_all(pack_bytes) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("write pack: {e}"));
            }
            fs::rename(&tmp, &final_path).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("install pack: {e}")
            })?;
        }
        self.reload_packs()?;
        Ok(final_path)
    }

    pub fn head_ref(&self) -> Result<String, String> {
        let raw = fs::read_to_string(self.git_dir.join("HEAD")).map_err(|e| format!("read HEAD: {e}"))?;
        let trimmed = raw.trim();
        if let Some(target) = trimmed.strip_prefix("ref: ") { Ok(target.to_owned()) } else { Ok("HEAD".to_owned()) }
    }

    pub fn read_ref(&self, refname: &str) -> Result<Option<B3Oid>, String> {
        if refname == "HEAD" {
            let raw = fs::read_to_string(self.git_dir.join("HEAD")).map_err(|e| format!("read HEAD: {e}"))?;
            let trimmed = raw.trim();
            if let Some(target) = trimmed.strip_prefix("ref: ") {
                return self.read_ref(target);
            }
            return Ok(Some(decode_lower_hex::<32>(trimmed)?));
        }
        validate_refname(refname)?;
        let p = self.git_dir.join(refname);
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p).map_err(|e| format!("read ref {refname}: {e}"))?;
        Ok(Some(decode_lower_hex::<32>(raw.trim())?))
    }

    /// Atomically update `refname` to `new_oid` and append a tamper-evident `audit.log` entry.
    pub fn update_ref(&self, refname: &str, new_oid: &B3Oid, action: &str, source: &str) -> Result<(), String> {
        let old_oid = self.read_ref(refname)?.unwrap_or(ZERO_B3);
        let dest = if refname == "HEAD" {
            self.git_dir.join("HEAD")
        } else {
            validate_refname(refname)?;
            self.git_dir.join(refname)
        };
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir ref parent: {e}"))?;
        }
        let tmp = dest.with_extension(format!("ref.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let content = format!("{}\n", to_hex(new_oid));
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create tmp ref: {e}"))?;
        if let Err(e) = f.write_all(content.as_bytes()) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write ref: {e}"));
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename ref: {e}")
        })?;
        append_audit_entry(&self.audit_log_path(), &self.ctx, action, refname, &old_oid, new_oid, source)?;
        Ok(())
    }

    pub fn list_refs(&self) -> Result<BTreeMap<String, B3Oid>, String> {
        let mut out = BTreeMap::new();
        let refs_root = self.git_dir.join("refs");
        if !refs_root.exists() {
            return Ok(out);
        }
        let mut stack = vec![(refs_root, "refs".to_owned())];
        while let Some((dir, prefix)) = stack.pop() {
            let mut entries: Vec<_> =
                fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let name = e.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if s.ends_with(".tmp") {
                    continue;
                }
                let p = e.path();
                let full = format!("{prefix}/{s}");
                if p.is_dir() {
                    stack.push((p, full));
                } else if p.is_file() {
                    let raw = fs::read_to_string(&p).map_err(|er| format!("read ref {full}: {er}"))?;
                    let oid = decode_lower_hex::<32>(raw.trim()).map_err(|er| format!("bad ref {full}: {er}"))?;
                    out.insert(full, oid);
                }
            }
        }
        Ok(out)
    }

    /// Resolve a ref name, full 64-hex `b3` OID, unique hex prefix, or 40-hex legacy SHA-1 (via `legacy-sha1.map`).
    pub fn resolve_rev(&self, rev: &str) -> Result<B3Oid, String> {
        if rev == "HEAD" {
            return self.read_ref("HEAD")?.ok_or_else(|| "HEAD points to an unborn branch".to_string());
        }
        for candidate in [rev.to_owned(), format!("refs/heads/{rev}"), format!("refs/tags/{rev}"), format!("refs/remotes/{rev}")] {
            if let Ok(Some(oid)) = self.read_ref(&candidate) {
                return Ok(oid);
            }
        }
        if rev.len() == 64
            && let Ok(oid) = decode_lower_hex::<32>(rev)
            && self.has_object(&oid)
        {
            return Ok(oid);
        }
        // Check legacy 40-hex SHA-1 via static read-only legacy-sha1.map (ZERO SHA-1 hashing code!).
        if rev.len() == 40
            && let Ok(sha1) = decode_lower_hex::<20>(rev)
        {
            let lmap = LegacySha1Map::load(&self.legacy_map_path(), &self.ctx)?;
            if let Some(b3) = lmap.lookup_sha1(&sha1) {
                return Ok(b3);
            }
        }
        if (6..64).contains(&rev.len()) && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            let matches: Vec<B3Oid> = self.obj_map.keys().copied().filter(|k| to_hex(k).starts_with(rev)).collect();
            if matches.len() == 1 {
                return Ok(matches[0]);
            }
            if matches.len() > 1 {
                return Err(format!("ambiguous b3 OID prefix {rev:?} ({} matches)", matches.len()));
            }
        }
        Err(format!("cannot resolve revision {rev:?}"))
    }
}

fn validate_refname(refname: &str) -> Result<(), String> {
    if !refname.starts_with("refs/") || refname.contains("..") || refname.contains('\\') || refname.ends_with('/') {
        return Err(format!("invalid refname {refname:?}"));
    }
    Ok(())
}
