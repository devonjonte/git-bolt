//! Stages 1–3 stock-Git overlay (`bolt-tree`, `bolt-parent`, `bolt-gitlink`):
//!
//! - **Stage 1 (Invisible):** `git bolt enable` wires Git 2.56+ native `[hook]` entries
//!   (`hook.bolt-*`, never touching `core.hooksPath`). Commits silently carry hidden
//!   `bolt-tree` / `bolt-parent` (and `bolt-gitlink`) BLAKE3 headers computed over the exact
//!   Stage 4 SHA-1-free canonical object model (`src/canonical.rs`). Zero visible changes on
//!   GitHub or for non-upgraded teammates; commits with existing `gpgsig` signatures (GPG/SSH/X.509)
//!   are left untouched rather than stripping another tool's signature.
//! - **Stage 2 (Visible / Audit):** `git bolt id`, `git bolt check`, `git bolt fsck`,
//!   `git bolt coverage`, and optional `bolt.missing = warn` report BLAKE3 coverage while keeping
//!   100% normal repository, branch, and tag names.
//! - **Stage 3 (Required-or-Error-Out):** `git bolt policy --missing error` enforces verified
//!   BLAKE3 headers on all incoming remote/tag updates before throwing the Stage 4 `b3-only` switch.

use crate::canonical::{
    B3Oid, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD, build_canonical_commit,
    build_canonical_tag, encode_canonical_tree, extract_raw_gpgsig, sanitize_for_tty, split_header_body, split_tag_trailing_sig,
};
use crate::git::{
    Dig, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, Oid, StoreError, StoreErrorKind, TreeEntry, ZERO_OID, parse_commit_tree_and_parents, parse_git_tree,
    parse_tag_target, resolve_real_git,
};
use crate::hex::{agree, decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;
use std::vec::IntoIter;

pub const HEADER_TREE_PREFIX: &[u8] = b"bolt-tree ";
pub const HEADER_PARENT_PREFIX: &[u8] = b"bolt-parent ";
pub const HEADER_GITLINK_PREFIX: &[u8] = b"bolt-gitlink ";

const MAX_HOOK_STDIN_BYTES: usize = MAX_METADATA_OBJECT_BYTES;

const HOOKS: [(&str, &str, &str); 4] = [
    ("bolt-post-commit", "post-commit", "__hook-post-commit"),
    ("bolt-post-merge", "post-merge", "__hook-post-merge"),
    ("bolt-post-rewrite", "post-rewrite", "__hook-post-rewrite"),
    ("bolt-reference-transaction", "reference-transaction", "__hook-reference-transaction"),
];

/// Map from submodule SHA-1 commit OID to its canonical 32-byte BLAKE3 commit OID.
pub type GitlinkMap = BTreeMap<Oid, B3Oid>;

/// Fresh memory-only digest memoization table scoped to one operation (never reads unverified disk caches).
pub struct DigestCache {
    blobs: HashMap<Oid, Dig>,
    trees_plain: HashMap<Oid, (Dig, usize)>,
    commits: HashMap<Oid, Dig>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self { blobs: HashMap::new(), trees_plain: HashMap::new(), commits: HashMap::new() }
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<Dig> {
        self.blobs.get(oid).copied()
    }
    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(Dig, usize)> {
        self.trees_plain.get(oid).copied()
    }
    pub fn get_commit(&self, oid: &Oid) -> Option<Dig> {
        self.commits.get(oid).copied()
    }

    fn put_blob(&mut self, oid: Oid, dig: Dig) {
        self.blobs.insert(oid, dig);
    }
    fn put_tree_plain(&mut self, oid: Oid, dig: Dig, height: usize) {
        self.trees_plain.insert(oid, (dig, height));
    }
    fn put_commit(&mut self, oid: Oid, dig: Dig) {
        self.commits.insert(oid, dig);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClass {
    Carrying { expected_tree: Dig, expected_parents: Vec<Dig>, gitlinks: GitlinkMap },
    Plain,
    Stale,
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub raw: Vec<u8>,
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub class: CommitClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    Mismatch,
    Incomplete,
    NotACommit,
    StoreFailure,
}

#[derive(Clone, Debug)]
pub struct ChainError {
    pub kind: ChainErrorKind,
    pub message: String,
}

impl ChainError {
    pub fn mismatch(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Mismatch, message: msg.into() }
    }
    pub fn incomplete(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Incomplete, message: msg.into() }
    }
    pub fn not_a_commit(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::NotACommit, message: msg.into() }
    }
    pub fn store(e: StoreError) -> Self {
        match e.kind {
            StoreErrorKind::Missing => Self::incomplete(e.message),
            StoreErrorKind::Failed => Self { kind: ChainErrorKind::StoreFailure, message: e.message },
        }
    }
}

/// Strictly parse a raw commit object's `tree`, `parent`, `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers.
pub fn parse_commit(raw: Vec<u8>) -> Result<ParsedCommit, ChainError> {
    let (tree, parents) = parse_commit_tree_and_parents(&raw).map_err(ChainError::mismatch)?;
    let (header_bytes, _) = split_header_body(&raw);

    let mut tree_claims: Vec<(Oid, Dig)> = Vec::new();
    let mut parent_claims: Vec<Dig> = Vec::new();
    let mut gitlinks: GitlinkMap = BTreeMap::new();

    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(HEADER_TREE_PREFIX) {
            let s = std::str::from_utf8(rest).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-tree header"))?;
            let parts: Vec<&str> = s.split(' ').collect();
            if parts.first() == Some(&"blake3") {
                if parts.len() != 3 {
                    return Err(ChainError::mismatch(format!("malformed bolt-tree blake3 header: {s:?}")));
                }
                let claim_tree = decode_lower_hex::<20>(parts[1]).map_err(|e| ChainError::mismatch(format!("bad bolt-tree oid: {e}")))?;
                let claim_dig = decode_lower_hex::<32>(parts[2]).map_err(|e| ChainError::mismatch(format!("bad bolt-tree digest: {e}")))?;
                tree_claims.push((claim_tree, claim_dig));
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_PARENT_PREFIX) {
            let s = std::str::from_utf8(rest).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-parent header"))?;
            let parts: Vec<&str> = s.split(' ').collect();
            if parts.first() == Some(&"blake3") {
                if parts.len() != 2 {
                    return Err(ChainError::mismatch(format!("malformed bolt-parent blake3 header: {s:?}")));
                }
                let claim_dig = decode_lower_hex::<32>(parts[1]).map_err(|e| ChainError::mismatch(format!("bad bolt-parent digest: {e}")))?;
                parent_claims.push(claim_dig);
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_GITLINK_PREFIX) {
            let s = std::str::from_utf8(rest).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-gitlink header"))?;
            let parts: Vec<&str> = s.split(' ').collect();
            if parts.first() == Some(&"blake3") {
                if parts.len() != 3 {
                    return Err(ChainError::mismatch(format!("malformed bolt-gitlink blake3 header: {s:?}")));
                }
                let sub_sha1 = decode_lower_hex::<20>(parts[1]).map_err(|e| ChainError::mismatch(format!("bad bolt-gitlink sha1: {e}")))?;
                let sub_b3 = decode_lower_hex::<32>(parts[2]).map_err(|e| ChainError::mismatch(format!("bad bolt-gitlink digest: {e}")))?;
                if let Some(prev) = gitlinks.insert(sub_sha1, sub_b3)
                    && prev != sub_b3
                {
                    return Err(ChainError::mismatch("conflicting duplicate bolt-gitlink headers"));
                }
            }
        }
    }

    let class = match tree_claims.as_slice() {
        [] if parent_claims.is_empty() && gitlinks.is_empty() => CommitClass::Plain,
        [] => return Err(ChainError::mismatch("bolt-parent/bolt-gitlink blake3 header(s) without bolt-tree header")),
        [(claim_tree, claim_dig)] => {
            if *claim_tree != tree {
                CommitClass::Stale
            } else if parent_claims.len() != parents.len() {
                return Err(ChainError::mismatch(format!(
                    "bolt-parent count ({}) does not match commit parent count ({})",
                    parent_claims.len(),
                    parents.len()
                )));
            } else {
                CommitClass::Carrying { expected_tree: *claim_dig, expected_parents: parent_claims, gitlinks }
            }
        }
        _ => return Err(ChainError::mismatch("duplicate bolt-tree blake3 headers")),
    };

    Ok(ParsedCommit { raw, tree, parents, class })
}

/// Stream a blob directly from `git cat-file --batch-command` into strictly single-threaded BLAKE3.
pub fn hash_blob_streaming(repo: &mut GitRepo, ctx: &ContextKeys, oid: &Oid, cache: &mut DigestCache) -> Result<Dig, ChainError> {
    if let Some(d) = cache.get_blob(oid) {
        return Ok(d);
    }
    let dig = repo.stream_object(
        oid,
        ObjKind::Blob,
        ChainError::store,
        |kind| ChainError::mismatch(format!("expected blob for {}, got {}", to_hex(oid), kind.as_str())),
        |size, reader| {
            let mut buf = [0u8; SMALL_BLOB_THRESHOLD];
            if size <= u64::try_from(SMALL_BLOB_THRESHOLD).unwrap() {
                let len = usize::try_from(size).unwrap();
                reader.read_exact(&mut buf[..len]).map_err(|e| ChainError::store(StoreError::failed(format!("blob read: {e}"))))?;
                Ok(*TreeHasher::new(Mode::DeriveKeyWith(&ctx.file)).on_this_core().hash(&buf[..len]).as_bytes())
            } else {
                let mut hasher = convenience::Hasher::new(Mode::DeriveKeyWith(&ctx.file), None);
                let mut remaining = size;
                while remaining > 0 {
                    let want = usize::try_from(remaining.min(u64::try_from(SMALL_BLOB_THRESHOLD).unwrap())).unwrap();
                    reader.read_exact(&mut buf[..want]).map_err(|e| ChainError::store(StoreError::failed(format!("blob stream read: {e}"))))?;
                    hasher.update(&buf[..want]);
                    remaining -= u64::try_from(want).unwrap();
                }
                Ok(*hasher.finalize().as_bytes())
            }
        },
    )?;
    cache.put_blob(*oid, dig);
    Ok(dig)
}

/// Resolve any local checked-out submodule gitlinks inside `root_tree` into `GitlinkMap`.
pub fn resolve_local_gitlinks(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid) -> Result<GitlinkMap, ChainError> {
    let mut out = BTreeMap::new();
    let Some(work_tree) = repo.work_tree() else {
        return Ok(out);
    };
    let mut stack: Vec<(Oid, std::path::PathBuf)> = vec![(*root_tree, work_tree)];
    let mut seen: HashSet<Oid> = HashSet::new();
    while let Some((tree_oid, dir_path)) = stack.pop() {
        if stack.len() >= MAX_TREE_DEPTH || !seen.insert(tree_oid) {
            continue;
        }
        let (kind, raw) = repo.read_object(&tree_oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        for e in parse_git_tree(&raw).map_err(ChainError::mismatch)? {
            let Ok(name_str) = std::str::from_utf8(&e.name) else {
                continue;
            };
            let child_path = dir_path.join(name_str);
            if e.is_dir {
                stack.push((e.oid, child_path));
            } else if e.is_gitlink
                && !out.contains_key(&e.oid)
                && child_path.join(".git").exists()
                && let Ok(mut sub_repo) = GitRepo::open(Some(&child_path))
            {
                let mut sub_cache = DigestCache::memory_only();
                if let Ok(sub_b3) = compute_commit_digest(&mut sub_repo, ctx, &e.oid, &mut sub_cache) {
                    out.insert(e.oid, sub_b3);
                }
            }
        }
    }
    Ok(out)
}

/// Compute the canonical BLAKE3 directory digest (`CTX_DIR`, `SPEC.md §3.2`) of `root_oid`.
pub fn compute_tree_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, gitlinks: &GitlinkMap, cache: &mut DigestCache) -> Result<Dig, ChainError> {
    let use_plain_cache = gitlinks.is_empty();
    if use_plain_cache && let Some((d, _)) = cache.get_tree_plain(root_oid) {
        return Ok(d);
    }
    struct Frame {
        oid: Oid,
        entries: IntoIter<TreeEntry>,
        canon: Vec<CanonicalTreeEntry>,
        max_child_height: usize,
    }

    let (kind, raw) = repo.read_object(root_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected tree for {}, got {}", to_hex(root_oid), kind.as_str())));
    }
    let entries = parse_git_tree(&raw).map_err(ChainError::mismatch)?;
    let mut stack = vec![Frame { oid: *root_oid, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0 }];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<Oid, (Dig, usize)> = HashMap::new();

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                let target = match gitlinks.get(&e.oid) {
                    Some(&b3) => GitlinkTarget::Blake3(b3),
                    None => GitlinkTarget::LegacySha1(e.oid),
                };
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Gitlink(target) });
            } else if e.is_dir {
                let cached = if use_plain_cache { cache.get_tree_plain(&e.oid) } else { local_trees.get(&e.oid).copied() };
                if let Some((d, child_h)) = cached {
                    if cur_depth + child_h > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.max_child_height = top.max_child_height.max(child_h);
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree(d) });
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let (ck, craw) = repo.read_object(&e.oid).map_err(ChainError::store)?;
                    if ck != ObjKind::Tree {
                        return Err(ChainError::mismatch(format!("expected subtree for {}, got {}", to_hex(&e.oid), ck.as_str())));
                    }
                    let centries = parse_git_tree(&craw).map_err(ChainError::mismatch)?;
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree([0u8; 32]) });
                    stack.push(Frame { oid: e.oid, entries: centries.into_iter(), canon: Vec::new(), max_child_height: 0 });
                }
            } else {
                let d = hash_blob_streaming(repo, ctx, &e.oid, cache)?;
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Blob(d) });
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let encoded = encode_canonical_tree(&done.canon).map_err(ChainError::mismatch)?;
            let dig = ctx.hash_dir(&encoded);
            let height = done.max_child_height + 1;
            if use_plain_cache {
                cache.put_tree_plain(done.oid, dig, height);
            } else {
                local_trees.insert(done.oid, (dig, height));
            }
            if let Some(parent) = stack.last_mut() {
                parent.max_child_height = parent.max_child_height.max(height);
                parent.canon.last_mut().unwrap().target = CanonicalTreeTarget::Tree(dig);
            } else {
                return Ok(dig);
            }
        }
    }
}

/// Compute the unified canonical SHA-1-free BLAKE3 commit digest (`CTX_COMMIT`, `SPEC.md §3.3`).
pub fn compute_commit_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, cache: &mut DigestCache) -> Result<Dig, ChainError> {
    if let Some(d) = cache.get_commit(root_oid) {
        return Ok(d);
    }

    let mut stack: Vec<(Oid, Option<ParsedCommit>)> = vec![(*root_oid, None)];
    let mut active: HashSet<Oid> = HashSet::new();

    while let Some((oid, parsed_opt)) = stack.pop() {
        let parsed = match parsed_opt {
            Some(p) => p,
            None => {
                if !active.insert(oid) {
                    return Err(ChainError::mismatch(format!("commit graph cycle at {}", to_hex(&oid))));
                }
                let (kind, raw) = repo.read_object(&oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit {
                    return Err(ChainError::mismatch(format!("expected commit for {}, got {}", to_hex(&oid), kind.as_str())));
                }
                let p = parse_commit(raw)?;
                if let CommitClass::Carrying { ref expected_tree, ref expected_parents, .. } = p.class {
                    active.remove(&oid);
                    let canon = build_canonical_commit(expected_tree, expected_parents, &p.raw);
                    cache.put_commit(oid, ctx.hash_commit(&canon));
                    continue;
                }
                let missing_parents: Vec<Oid> = p.parents.iter().copied().filter(|pid| cache.get_commit(pid).is_none()).collect();
                if !missing_parents.is_empty() {
                    stack.push((oid, Some(p)));
                    for pid in missing_parents.into_iter().rev() {
                        stack.push((pid, None));
                    }
                    continue;
                }
                p
            }
        };
        active.remove(&oid);
        let empty_gl = GitlinkMap::new();
        let tree_dig = compute_tree_digest(repo, ctx, &parsed.tree, &empty_gl, cache)?;
        let mut parent_digs = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let pd = cache.get_commit(pid).ok_or_else(|| ChainError::mismatch("missing computed parent digest"))?;
            parent_digs.push(pd);
        }
        let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
        cache.put_commit(oid, ctx.hash_commit(&canon));
    }

    cache.get_commit(root_oid).ok_or_else(|| ChainError::mismatch("failed to compute commit digest"))
}

/// Result of canonicalizing a stock Git annotated tag into Stage 4 bytes.
pub struct CanonicalizedTag {
    pub bytes: Vec<u8>,
    pub oid: B3Oid,
    pub trailing_sig: Option<Vec<u8>>,
}

/// Build canonical SHA-1-free `CanonicalTag` bytes and digest for an annotated tag.
pub fn canonicalize_git_tag(repo: &mut GitRepo, ctx: &ContextKeys, raw_tag: &[u8], cache: &mut DigestCache) -> Result<CanonicalizedTag, ChainError> {
    let (body_no_sig, sig_opt) = split_tag_trailing_sig(raw_tag);
    let (target_oid, target_kind) = parse_tag_target(body_no_sig).map_err(ChainError::mismatch)?;
    let target_b3 = match target_kind {
        ObjKind::Commit => compute_commit_digest(repo, ctx, &target_oid, cache)?,
        ObjKind::Tree => compute_tree_digest(repo, ctx, &target_oid, &GitlinkMap::new(), cache)?,
        ObjKind::Blob => hash_blob_streaming(repo, ctx, &target_oid, cache)?,
        ObjKind::Tag => {
            let (_, target_raw) = repo.read_object(&target_oid).map_err(ChainError::store)?;
            canonicalize_git_tag(repo, ctx, &target_raw, cache)?.oid
        }
    };
    let bytes = build_canonical_tag(&target_b3, body_no_sig).map_err(ChainError::mismatch)?;
    let oid = ctx.hash_tag(&bytes);
    Ok(CanonicalizedTag { bytes, oid, trailing_sig: sig_opt.map(|s| s.to_vec()) })
}

/// Peel up to 64 annotated tag layers, validating declared target kind and rejecting cycles.
pub fn peel_to_commit(repo: &mut GitRepo, start: &Oid) -> Result<Oid, ChainError> {
    let mut cur = *start;
    let mut seen = HashSet::new();
    let mut expected_kind: Option<ObjKind> = None;
    for _ in 0..=64 {
        if !seen.insert(cur) {
            return Err(ChainError::mismatch("tag cycle"));
        }
        let (kind, _) = repo.object_info(&cur).map_err(ChainError::store)?;
        if let Some(exp) = expected_kind
            && kind != exp
        {
            return Err(ChainError::mismatch(format!("tag target type mismatch: declared {}, actual {}", exp.as_str(), kind.as_str())));
        }
        match kind {
            ObjKind::Commit => return Ok(cur),
            ObjKind::Tag => {
                let (_, raw) = repo.read_object(&cur).map_err(ChainError::store)?;
                let (next, decl_kind) = parse_tag_target(&raw).map_err(ChainError::mismatch)?;
                if decl_kind != ObjKind::Commit && decl_kind != ObjKind::Tag {
                    return Err(ChainError::not_a_commit(format!("tag targets {}", decl_kind.as_str())));
                }
                cur = next;
                expected_kind = Some(decl_kind);
            }
            other => return Err(ChainError::not_a_commit(format!("expected commit or tag, got {}", other.as_str()))),
        }
    }
    Err(ChainError::mismatch("tag chain exceeds depth 64"))
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub commit_oid: Oid,
    pub digest: Option<Dig>,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

/// Fully verify every reachable carrying commit and its BLAKE3 tree + parent chain starting at `tip`.
pub fn verify_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&Dig>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, ChainError> {
    let mut cache = DigestCache::memory_only();
    let mut visited: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    queue.push_back(*tip);
    visited.insert(*tip);

    let mut carrying_commits = 0usize;
    let mut plain_commits = 0usize;
    let mut tip_carries_lines = false;
    let mut shallow_boundary_hit = false;

    while let Some(oid) = queue.pop_front() {
        let (kind, raw) = repo.read_object(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Commit {
            return Err(ChainError::mismatch(format!("expected commit for {}, got {}", to_hex(&oid), kind.as_str())));
        }
        let parsed = parse_commit(raw)?;
        let is_graft = allow_shallow && repo.shallow.contains(&oid);

        match &parsed.class {
            CommitClass::Carrying { expected_tree, expected_parents, gitlinks } => {
                carrying_commits += 1;
                if oid == *tip {
                    tip_carries_lines = true;
                }
                let actual_tree = compute_tree_digest(repo, ctx, &parsed.tree, gitlinks, &mut cache)?;
                if actual_tree != *expected_tree {
                    return Err(ChainError::mismatch(format!(
                        "bolt-tree mismatch at commit {}: header {}, computed {}",
                        to_hex(&oid),
                        to_hex(expected_tree),
                        to_hex(&actual_tree)
                    )));
                }
                let canon = build_canonical_commit(expected_tree, expected_parents, &parsed.raw);
                cache.put_commit(oid, ctx.hash_commit(&canon));
                if is_graft {
                    shallow_boundary_hit = true;
                } else {
                    for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                        let actual_p = compute_commit_digest(repo, ctx, p_oid, &mut cache)?;
                        if actual_p != *exp_p {
                            return Err(ChainError::mismatch(format!(
                                "bolt-parent #{idx} mismatch at commit {}: header {}, computed {}",
                                to_hex(&oid),
                                to_hex(exp_p),
                                to_hex(&actual_p)
                            )));
                        }
                        if visited.insert(*p_oid) {
                            queue.push_back(*p_oid);
                        }
                    }
                }
            }
            CommitClass::Plain | CommitClass::Stale => {
                plain_commits += 1;
                if is_graft {
                    shallow_boundary_hit = true;
                } else {
                    for p_oid in &parsed.parents {
                        if visited.insert(*p_oid) {
                            queue.push_back(*p_oid);
                        }
                    }
                }
            }
        }
    }

    let tip_digest = if let Some(d) = cache.get_commit(tip) {
        Some(d)
    } else if need_tip_digest || expected_digest.is_some() || carrying_commits > 0 {
        Some(compute_commit_digest(repo, ctx, tip, &mut cache)?)
    } else {
        None
    };

    if let (Some(exp), Some(actual)) = (expected_digest, tip_digest.as_ref())
        && actual != exp
    {
        return Err(ChainError::mismatch(format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", to_hex(tip), to_hex(exp), to_hex(actual))));
    }

    Ok(VerifyReport { commit_oid: *tip, digest: tip_digest, carrying_commits, plain_commits, tip_carries_lines, shallow_boundary_hit })
}

/// Insert `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers right after `committer`.
pub fn insert_bolt_headers(raw_commit: &[u8], tree_oid: &Oid, tree_dig: &Dig, parent_digs: &[Dig], gitlinks: &GitlinkMap) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);

    let lines: Vec<&[u8]> = header_bytes.split(|&b| b == b'\n').collect();
    let mut new_lines: Vec<Vec<u8>> = Vec::with_capacity(lines.len() + 1 + parent_digs.len() + gitlinks.len());
    let mut inserted = false;
    let mut skipping_cont = false;

    for line in &lines {
        if line.starts_with(b" ") {
            if skipping_cont {
                continue;
            }
            new_lines.push(line.to_vec());
            continue;
        }
        if line.starts_with(HEADER_TREE_PREFIX)
            || line.starts_with(HEADER_PARENT_PREFIX)
            || line.starts_with(HEADER_GITLINK_PREFIX)
            || line.starts_with(b"signet-tree ")
            || line.starts_with(b"signet-parent ")
        {
            skipping_cont = true;
            continue;
        }
        skipping_cont = false;
        new_lines.push(line.to_vec());
        if line.starts_with(b"committer ") && !inserted {
            new_lines.push(format!("bolt-tree blake3 {} {}", to_hex(tree_oid), to_hex(tree_dig)).into_bytes());
            for pd in parent_digs {
                new_lines.push(format!("bolt-parent blake3 {}", to_hex(pd)).into_bytes());
            }
            for (sub_sha1, sub_b3) in gitlinks {
                new_lines.push(format!("bolt-gitlink blake3 {} {}", to_hex(sub_sha1), to_hex(sub_b3)).into_bytes());
            }
            inserted = true;
        }
    }
    if !inserted {
        new_lines.push(format!("bolt-tree blake3 {} {}", to_hex(tree_oid), to_hex(tree_dig)).into_bytes());
        for pd in parent_digs {
            new_lines.push(format!("bolt-parent blake3 {}", to_hex(pd)).into_bytes());
        }
        for (sub_sha1, sub_b3) in gitlinks {
            new_lines.push(format!("bolt-gitlink blake3 {} {}", to_hex(sub_sha1), to_hex(sub_b3)).into_bytes());
        }
    }

    let mut out = Vec::with_capacity(raw_commit.len() + 160 + 84 * (parent_digs.len() + gitlinks.len()));
    for (idx, l) in new_lines.iter().enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(l);
    }
    if let Some(body) = body_opt {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(body);
    }
    out
}

/// Add `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers to commit `oid` if missing or stale.
/// Commits carrying an existing `gpgsig` (GPG/SSH/X.509) are left untouched so external signatures
/// are never invalidated.
pub fn add_blake3_headers_to_commit(repo: &mut GitRepo, oid: &Oid) -> Result<Oid, String> {
    let (kind, raw) = repo.read_object(oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok(*oid);
    }
    let parsed = parse_commit(raw).map_err(|e| e.message)?;
    if matches!(parsed.class, CommitClass::Carrying { .. }) {
        return Ok(*oid);
    }
    if extract_raw_gpgsig(&parsed.raw).is_some() {
        // Leave externally signed commits untouched so GPG/SSH/X.509 signatures stay valid.
        return Ok(*oid);
    }

    let ctx = ContextKeys::new();
    let mut cache = DigestCache::memory_only();
    let gitlinks = resolve_local_gitlinks(repo, &ctx, &parsed.tree).map_err(|e| e.message)?;
    let tree_dig = compute_tree_digest(repo, &ctx, &parsed.tree, &gitlinks, &mut cache).map_err(|e| e.message)?;
    let mut parent_digs = Vec::with_capacity(parsed.parents.len());
    for p in &parsed.parents {
        parent_digs.push(compute_commit_digest(repo, &ctx, p, &mut cache).map_err(|e| e.message)?);
    }

    let final_bytes = insert_bolt_headers(&parsed.raw, &parsed.tree, &tree_dig, &parent_digs, &gitlinks);
    repo.hash_object_write(ObjKind::Commit, &final_bytes)
}

fn current_exe_str() -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| format!("locate git-bolt executable: {e}"))?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    canon.to_str().map(|s| s.to_owned()).ok_or_else(|| "non-UTF-8 executable path".to_string())
}

fn global_git_cmd() -> Result<Command, String> {
    let real_git = resolve_real_git()?;
    let mut cmd = Command::new(real_git);
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
    Ok(cmd)
}

fn git_config_set(global: bool, key: &str, value: &str) -> Result<(), String> {
    let mut cmd = global_git_cmd()?;
    cmd.arg("config").arg(if global { "--global" } else { "--local" });
    let out = cmd.args([key, value]).output().map_err(|e| format!("git config {key}: {e}"))?;
    if !out.status.success() {
        return Err(format!("git config {key} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn git_config_unset_all(global: bool, key: &str) -> Result<(), String> {
    let mut cmd = global_git_cmd()?;
    cmd.arg("config").arg(if global { "--global" } else { "--local" });
    let out = cmd.args(["--unset-all", key]).output().map_err(|e| format!("git config --unset-all {key}: {e}"))?;
    if !out.status.success() && out.status.code() != Some(5) {
        return Err(format!("git config --unset-all {key} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn supports_native_config_hooks(real_git: &Path) -> bool {
    Command::new(real_git).args(["hook", "list", "-h"]).output().is_ok_and(|o| {
        let txt = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        txt.contains("git hook list")
    })
}

/// Install Git 2.56+ native `[hook]` entries (`hook.bolt-*`; leaves `core.hooksPath` untouched).
pub fn enable_bolt(global: bool) -> Result<(), String> {
    let real_git = resolve_real_git()?;
    if !supports_native_config_hooks(&real_git) {
        return Err("git-bolt enable requires Git 2.56+ native config hooks (`git hook list`); \
             upgrade Git or wire the four hooks (`__hook-post-commit`, `__hook-post-merge`, \
             `__hook-post-rewrite`, `__hook-reference-transaction`) in your hook runner"
            .into());
    }
    let exe = current_exe_str()?;
    let q_exe = posix_single_quote(&exe);
    for (name, event, subcmd) in HOOKS {
        git_config_set(global, &format!("hook.{name}.event"), event)?;
        git_config_set(global, &format!("hook.{name}.command"), &format!("{q_exe} {subcmd}"))?;
    }
    Ok(())
}

pub fn disable_bolt(global: bool) -> Result<(), String> {
    for (name, _, _) in HOOKS {
        git_config_unset_all(global, &format!("hook.{name}.event"))?;
        git_config_unset_all(global, &format!("hook.{name}.command"))?;
    }
    Ok(())
}

/// Set Stage 1/2/3 missing-header policy (`ignore` | `warn` | `error`) via `bolt.missing`.
pub fn set_missing_policy(global: bool, policy: &str) -> Result<(), String> {
    if !matches!(policy, "ignore" | "warn" | "error") {
        return Err(format!("invalid bolt.missing policy {policy:?} (expected ignore, warn, or error)"));
    }
    git_config_set(global, "bolt.missing", policy)
}

fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = io::stdin().take(u64::try_from(limit + 1).unwrap());
    limited.read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > limit {
        return Err(format!("stdin exceeds {limit}-byte limit"));
    }
    Ok(buf)
}

pub fn run_post_commit_hook() -> Result<(), String> {
    if env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1") {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse("HEAD")?;
    let new_oid = add_blake3_headers_to_commit(&mut repo, &head_oid)?;
    if new_oid == head_oid {
        return Ok(());
    }
    let sym = repo.run_output(["symbolic-ref", "-q", "HEAD"])?;
    let target_ref = if sym.status.success() { String::from_utf8_lossy(&sym.stdout).trim().to_owned() } else { "HEAD".to_owned() };
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["update-ref", "--no-deref", "-m", "git-bolt: add BLAKE3 commit headers", &target_ref, &to_hex(&new_oid), &to_hex(&head_oid)])
        .output()
        .map_err(|e| format!("git update-ref: {e}"))?;
    if !out.status.success() {
        return Err(format!("update-ref after adding BLAKE3 headers failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

pub fn run_post_merge_hook() -> Result<(), String> {
    if env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1") {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse("HEAD")?;
    let (kind, raw) = repo.read_object(&head_oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok(());
    }
    let parsed = parse_commit(raw).map_err(|e| e.message)?;
    if parsed.parents.len() < 2 {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"])?;
    if reflog.status.success() && String::from_utf8_lossy(&reflog.stdout).contains("Fast-forward") {
        return Ok(());
    }
    let on_remote = repo.run_output(["for-each-ref", "--contains", &to_hex(&head_oid), "refs/remotes/"])?;
    if on_remote.status.success() && !on_remote.stdout.is_empty() {
        return Ok(());
    }
    run_post_commit_hook()
}

pub fn run_post_rewrite_hook() -> Result<(), String> {
    if env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1") {
        return Ok(());
    }
    let _ = read_bounded_stdin(MAX_HOOK_STDIN_BYTES);
    run_post_commit_hook()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    Delete,
    Object(Oid),
    Symbolic(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub target: RefTarget,
}

/// Verify a batch of incoming ref updates under BLAKE3 chain integrity, `bolt.missing` policy,
/// and optional advanced `+blake3-<64>` refname pins.
pub fn verify_ref_batch(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let ctx = ContextKeys::new();
    let missing_policy = repo.config_get_checked("bolt.missing")?.unwrap_or_else(|| "ignore".into());
    if !matches!(missing_policy.as_str(), "ignore" | "warn" | "error") {
        return Err(format!("invalid bolt.missing config {missing_policy:?}"));
    }

    for u in updates {
        let refname = u.refname.as_str();
        let new_oid = match &u.target {
            RefTarget::Delete => continue,
            RefTarget::Symbolic(_) => continue,
            RefTarget::Object(oid) => *oid,
        };
        let b3_pin: Option<Dig> = extract_blake3_pin_from_refname(refname)?;

        // Local branches in non-bare repos with no pin skip heavy chain walk on every commit when policy=ignore.
        let is_local_branch = !repo.is_bare && (refname == "HEAD" || refname.starts_with("refs/heads/"));
        if is_local_branch && b3_pin.is_none() && missing_policy == "ignore" {
            continue;
        }

        let commit_oid = match peel_to_commit(repo, &new_oid) {
            Ok(c) => c,
            Err(e) if e.kind == ChainErrorKind::NotACommit => {
                if b3_pin.is_some() {
                    return Err(format!("ref {} pins a BLAKE3 commit digest but {}", sanitize_for_tty(refname), e.message));
                }
                continue;
            }
            Err(e) => return Err(format!("ref {}: {}", sanitize_for_tty(refname), e.message)),
        };

        let report = verify_commit_chain(repo, &ctx, &commit_oid, b3_pin.as_ref(), true, false)
            .map_err(|e| format!("ref {}: {}", sanitize_for_tty(refname), e.message))?;

        if !report.tip_carries_lines && !is_local_branch {
            match missing_policy.as_str() {
                "error" => return Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),
                "warn" => eprintln!("git-bolt: warning: ref {} carries no BLAKE3 headers", sanitize_for_tty(refname)),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Strictly parse Git `reference-transaction` stdin lines on exact ASCII spaces (`0x20`).
pub fn parse_ref_transaction_lines(stdin_bytes: &[u8]) -> Result<Vec<RefUpdate>, String> {
    let text = std::str::from_utf8(stdin_bytes).map_err(|_| "reference-transaction stdin is not valid UTF-8".to_string())?;
    let mut updates = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((_old_s, rest)) = line.split_once(' ') else {
            return Err("malformed reference-transaction record: missing first ASCII space".into());
        };
        let Some((new_s, refname)) = rest.split_once(' ') else {
            return Err("malformed reference-transaction record: missing second ASCII space".into());
        };
        if refname.is_empty() {
            return Err("malformed reference-transaction record: empty refname".into());
        }
        let target = if let Some(sym) = new_s.strip_prefix("ref:") {
            RefTarget::Symbolic(sym.to_owned())
        } else {
            let oid = decode_lower_hex::<20>(new_s).map_err(|e| format!("malformed reference-transaction new OID {new_s:?}: {e}"))?;
            if oid == ZERO_OID { RefTarget::Delete } else { RefTarget::Object(oid) }
        };
        updates.push(RefUpdate { refname: refname.to_owned(), target });
    }
    Ok(updates)
}

pub fn run_reference_transaction_hook(phase: &str) -> Result<(), String> {
    if env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1") || phase != "prepared" {
        return Ok(());
    }
    let stdin_bytes = read_bounded_stdin(MAX_HOOK_STDIN_BYTES)?;
    let updates = parse_ref_transaction_lines(&stdin_bytes)?;
    if updates.is_empty() {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    verify_ref_batch(&mut repo, &updates)
}

/// Check a single revision in a Stage 1–3 Git repo (BLAKE3 chain + optional `--expect` / `+blake3-`).
pub fn check_revision(repo: &mut GitRepo, rev: &str, expected_digest: Option<&Dig>, no_shallow: bool) -> Result<String, String> {
    let ctx = ContextKeys::new();
    let full_ref = repo.resolve_full_refname(rev)?.unwrap_or_else(|| rev.to_owned());
    let oid = repo.rev_parse(rev)?;
    let commit_oid = peel_to_commit(repo, &oid).map_err(|e| e.message)?;

    let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;
    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))
    })?;

    let report = verify_commit_chain(repo, &ctx, &commit_oid, want_dig.as_ref(), !no_shallow, true).map_err(|e| e.message)?;
    let shown_digest = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
    let shallow_note = if report.shallow_boundary_hit { " (shallow graft verified)" } else { "" };
    Ok(format!(
        "OK {}\n  blake3:  {}\n  commits: {} carrying, {} plain{}",
        sanitize_for_tty(rev),
        to_hex(&shown_digest),
        report.carrying_commits,
        report.plain_commits,
        shallow_note
    ))
}

/// Audit all refs in a Stage 1–3 repository (run alongside `git fsck`).
pub fn fsck_repo(repo: &mut GitRepo) -> Result<String, String> {
    let refs = repo.for_each_ref(None)?;
    let mut updates = Vec::with_capacity(refs.len());
    for (refname, oid) in &refs {
        updates.push(RefUpdate { refname: refname.clone(), target: RefTarget::Object(*oid) });
    }
    verify_ref_batch(repo, &updates)?;

    let ctx = ContextKeys::new();
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    for (_refname, oid) in &refs {
        let Ok(commit_oid) = peel_to_commit(repo, oid) else {
            continue;
        };
        let rep = verify_commit_chain(repo, &ctx, &commit_oid, None, true, false).map_err(|e| e.message)?;
        if rep.tip_carries_lines {
            carrying_tips += 1;
        }
        checked += 1;
    }
    Ok(format!("git-bolt fsck: {checked} ref(s) verified cleanly ({carrying_tips} carrying BLAKE3 headers)."))
}

/// Report Stage 1–3 adoption coverage across all refs (helps teams decide when to enable Stage 3 / Stage 4).
pub fn coverage_report(repo: &mut GitRepo) -> Result<String, String> {
    let ctx = ContextKeys::new();
    let refs = repo.for_each_ref(None)?;
    let mut total_refs = 0usize;
    let mut carrying_refs = 0usize;
    let mut plain_refs: Vec<String> = Vec::new();
    for (refname, oid) in &refs {
        let Ok(commit_oid) = peel_to_commit(repo, oid) else {
            continue;
        };
        total_refs += 1;
        let rep = verify_commit_chain(repo, &ctx, &commit_oid, None, true, false).map_err(|e| e.message)?;
        if rep.tip_carries_lines {
            carrying_refs += 1;
        } else {
            plain_refs.push(refname.clone());
        }
    }
    let missing_policy = repo.config_get_checked("bolt.missing")?.unwrap_or_else(|| "ignore".into());
    let mut out = format!("git-bolt coverage (policy: bolt.missing={missing_policy}): {carrying_refs}/{total_refs} ref tips carry BLAKE3 headers.");
    for r in &plain_refs {
        out.push_str(&format!("\n  plain tip: {}", sanitize_for_tty(r)));
    }
    Ok(out)
}
