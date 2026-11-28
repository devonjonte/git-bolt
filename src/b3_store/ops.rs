//! Native Stage 4 (`b3-only`) user operations:
//! - Daily workflow: `status`, `add`, `commit`, `tag`, `log`, `checkout`, `clone`, `fetch`, `push`
//! - Detection & forensics: `fsck` (chunk-pinpointing!), `inspect`, `audit-log`
//! - Remediation: `quarantine`, `repair`

use crate::b3_store::B3Repo;
use crate::b3_store::audit::{LegacySha1Map, verify_and_read_audit_log};
use crate::b3_store::index::{B3Index, IndexEntry, build_trees_from_index, flatten_tree, read_worktree_entry_bytes, stat_file_meta, write_worktree_file};
use crate::b3_store::pack::{PackAuditReport, audit_pack};
use crate::b3_store::wire::{decode_and_verify_wire_bundle, encode_wire_bundle};
use crate::b3_store::witness::{DetachedWitness, list_all_witnesses, list_witnesses_for, write_witness};
use crate::canonical::{
    B3Kind, B3Object, B3Oid, CanonicalTreeTarget, MAX_TREE_DEPTH, ZERO_B3, parse_canonical_commit, parse_canonical_tag, parse_canonical_tree, sanitize_for_tty,
    split_header_body,
};
use crate::hex::{extract_blake3_pin_from_refname, to_hex};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Peel a `b3_tag` chain (up to depth 64) to a `b3_commit`.
pub fn b3_peel_to_commit(repo: &B3Repo, start: &B3Oid) -> Result<B3Oid, String> {
    let mut cur = *start;
    let mut seen = HashSet::new();
    for _ in 0..=64 {
        if !seen.insert(cur) {
            return Err("b3 tag cycle".into());
        }
        let (kind, raw) = repo.read_object(&cur)?;
        match kind {
            B3Kind::Commit => return Ok(cur),
            B3Kind::Tag => {
                let (next, target_kind, _) = parse_canonical_tag(&raw)?;
                if target_kind != B3Kind::Commit && target_kind != B3Kind::Tag {
                    return Err(format!("tag targets {}, not commit", target_kind.as_str()));
                }
                cur = next;
            }
            other => return Err(format!("expected commit or tag, got {}", other.as_str())),
        }
    }
    Err("b3 tag chain exceeds depth 64".into())
}

/// Stage files (or `"."` for all working-tree files outside `.git`) into `B3Index` and `B3Pack`.
pub fn b3_add(repo: &mut B3Repo, paths: &[String]) -> Result<usize, String> {
    let mut index = B3Index::load(&repo.index_path(), &repo.ctx)?;
    let mut files_to_add: BTreeSet<String> = BTreeSet::new();

    for p in paths {
        let rel = p.trim_start_matches("./");
        let full = if rel.is_empty() || rel == "." { repo.work_tree.clone() } else { repo.work_tree.join(rel) };
        if !full.exists() && fs::symlink_metadata(&full).is_err() {
            return Err(format!("pathspec {p:?} did not match any files"));
        }
        collect_worktree_files(&repo.work_tree, &full, &mut files_to_add)?;
    }

    let mut new_blobs: Vec<(B3Kind, B3Oid, Vec<u8>)> = Vec::new();
    let mut staged = 0usize;
    for rel in files_to_add {
        let full = repo.work_tree.join(&rel);
        let (mode, mtime_sec, mtime_ns, size) = stat_file_meta(&full)?;
        let bytes = read_worktree_entry_bytes(&full, mode)?;
        let oid = repo.ctx.hash_file(&bytes);
        if !repo.has_object(&oid) {
            new_blobs.push((B3Kind::Blob, oid, bytes));
        }
        index.entries.insert(rel.clone(), IndexEntry { path: rel, mode, mtime_sec, mtime_ns, size, oid });
        staged += 1;
    }

    repo.write_objects_pack(&new_blobs)?;
    index.save(&repo.index_path(), &repo.ctx)?;
    Ok(staged)
}

fn collect_worktree_files(root: &Path, target: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    let meta = fs::symlink_metadata(target).map_err(|e| format!("stat {}: {e}", target.display()))?;
    if meta.file_type().is_dir() {
        let mut stack = vec![target.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).map_err(|e| format!("readdir {}: {e}", dir.display()))? {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry.file_name();
                if name == ".git" {
                    continue;
                }
                let p = entry.path();
                let m = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
                if m.file_type().is_dir() {
                    stack.push(p);
                } else {
                    let rel = p.strip_prefix(root).map_err(|e| e.to_string())?;
                    let rel_str = rel.to_str().ok_or("non-UTF-8 file path")?.replace('\\', "/");
                    out.insert(rel_str);
                }
            }
        }
    } else {
        let rel = target.strip_prefix(root).map_err(|e| e.to_string())?;
        let rel_str = rel.to_str().ok_or("non-UTF-8 file path")?.replace('\\', "/");
        out.insert(rel_str);
    }
    Ok(())
}

/// Fast pure-BLAKE3 working-tree status comparing HEAD tree, `B3Index`, and working tree.
pub fn b3_status(repo: &B3Repo) -> Result<String, String> {
    let index = B3Index::load(&repo.index_path(), &repo.ctx)?;
    let head_ref = repo.head_ref()?;
    let head_tree_map = match repo.read_ref("HEAD")? {
        Some(head_oid) => {
            let (kind, raw) = repo.read_object(&head_oid)?;
            if kind != B3Kind::Commit {
                return Err("HEAD does not point to a commit".into());
            }
            let (tree_oid, _) = parse_canonical_commit(&raw)?;
            flatten_tree(&|o| repo.read_object(o), &tree_oid)?
        }
        None => Default::default(),
    };

    let mut staged_changes = Vec::new();
    for (p, ie) in &index.entries {
        match head_tree_map.get(p) {
            None => staged_changes.push(format!("  new file:   {p}")),
            Some((hm, hoid)) if *hm != ie.mode || *hoid != ie.oid => staged_changes.push(format!("  modified:   {p}")),
            _ => {}
        }
    }
    for p in head_tree_map.keys() {
        if !index.entries.contains_key(p) {
            staged_changes.push(format!("  deleted:    {p}"));
        }
    }

    let mut worktree_changes = Vec::new();
    let mut tracked = BTreeSet::new();
    for (p, ie) in &index.entries {
        tracked.insert(p.clone());
        let full = repo.work_tree.join(p);
        if fs::symlink_metadata(&full).is_err() {
            worktree_changes.push(format!("  deleted:    {p}"));
            continue;
        }
        let (mode, sec, ns, size) = stat_file_meta(&full)?;
        if mode != ie.mode || size != ie.size {
            worktree_changes.push(format!("  modified:   {p}"));
            continue;
        }
        if sec == ie.mtime_sec && ns == ie.mtime_ns {
            continue;
        }
        let bytes = read_worktree_entry_bytes(&full, mode)?;
        let oid = repo.ctx.hash_file(&bytes);
        if oid != ie.oid {
            worktree_changes.push(format!("  modified:   {p}"));
        }
    }

    let mut all_wt = BTreeSet::new();
    collect_worktree_files(&repo.work_tree, &repo.work_tree, &mut all_wt)?;
    let untracked: Vec<String> = all_wt.into_iter().filter(|p| !tracked.contains(p)).collect();

    let mut out = format!("On {head_ref} (Stage 4 b3-only mode — zero SHA-1)\n");
    if staged_changes.is_empty() && worktree_changes.is_empty() && untracked.is_empty() {
        out.push_str("nothing to commit, working tree clean");
        return Ok(out);
    }
    if !staged_changes.is_empty() {
        out.push_str("Changes to be committed:\n");
        for l in staged_changes {
            out.push_str(&l);
            out.push('\n');
        }
    }
    if !worktree_changes.is_empty() {
        out.push_str("Changes not staged for commit:\n");
        for l in worktree_changes {
            out.push_str(&l);
            out.push('\n');
        }
    }
    if !untracked.is_empty() {
        out.push_str("Untracked files:\n");
        for u in untracked {
            out.push_str(&format!("  {u}\n"));
        }
    }
    Ok(out.trim_end().to_owned())
}

/// Create a native Stage 4 `CanonicalCommit` directly from `B3Index` (ZERO SHA-1!).
pub fn b3_commit(repo: &mut B3Repo, message: &str, author: &str) -> Result<B3Oid, String> {
    let index = B3Index::load(&repo.index_path(), &repo.ctx)?;
    let (tree_oid, mut objs) = build_trees_from_index(&repo.ctx, &index)?;
    let head_ref = repo.head_ref()?;
    let parent_opt = repo.read_ref("HEAD")?;

    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut raw = String::new();
    raw.push_str(&format!("tree {}\n", to_hex(&tree_oid)));
    if let Some(p) = parent_opt {
        raw.push_str(&format!("parent {}\n", to_hex(&p)));
    }
    raw.push_str(&format!("author {author} {ts} +0000\n"));
    raw.push_str(&format!("committer {author} {ts} +0000\n\n"));
    raw.push_str(message);
    if !message.ends_with('\n') {
        raw.push('\n');
    }

    let raw_bytes = raw.into_bytes();
    let commit_oid = repo.ctx.hash_commit(&raw_bytes);
    objs.push((B3Kind::Commit, commit_oid, raw_bytes));
    repo.write_objects_pack(&objs)?;
    repo.update_ref(&head_ref, &commit_oid, "commit", "local")?;
    Ok(commit_oid)
}

/// Create a lightweight or annotated Stage 4 tag (ZERO SHA-1!).
pub fn b3_tag(repo: &mut B3Repo, name: &str, target_rev: &str, message: Option<&str>, tagger: &str) -> Result<B3Oid, String> {
    let target_oid = repo.resolve_rev(target_rev)?;
    let refname = format!("refs/tags/{name}");
    if let Some(pin) = extract_blake3_pin_from_refname(&refname)? {
        let commit_oid = b3_peel_to_commit(repo, &target_oid)?;
        if commit_oid != pin {
            return Err(format!("tag {name:?} pins {}, but target resolves to {}", to_hex(&pin), to_hex(&commit_oid)));
        }
    }
    let final_oid = match message {
        None => target_oid,
        Some(msg) => {
            let (target_kind, _) = repo.read_object(&target_oid)?;
            let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let mut raw = format!("object {}\ntype {}\ntag {name}\ntagger {tagger} {ts} +0000\n\n{msg}", to_hex(&target_oid), target_kind.as_str());
            if !msg.ends_with('\n') {
                raw.push('\n');
            }
            let bytes = raw.into_bytes();
            let tag_oid = repo.ctx.hash_tag(&bytes);
            repo.write_objects_pack(&[(B3Kind::Tag, tag_oid, bytes)])?;
            tag_oid
        }
    };
    repo.update_ref(&refname, &final_oid, "tag", "local")?;
    Ok(final_oid)
}

/// Walk commit history starting at `rev` using pure `b3_commit` objects (~250 B each!).
pub fn b3_log(repo: &B3Repo, rev: &str, limit: usize) -> Result<String, String> {
    let start = repo.resolve_rev(rev)?;
    let start_commit = b3_peel_to_commit(repo, &start)?;
    let mut cur = Some(start_commit);
    let mut out = String::new();
    let mut shown = 0usize;
    let mut seen = HashSet::new();
    let mut open_packs: HashMap<usize, File> = HashMap::new();
    let has_witnesses_dir = repo.witnesses_dir().exists() && fs::read_dir(repo.witnesses_dir()).ok().is_some_and(|mut d| d.next().is_some());
    while let Some(oid) = cur {
        if shown >= limit || !seen.insert(oid) {
            break;
        }
        let (_, raw) = repo.read_object_cached(&oid, &mut open_packs)?;
        let (_, parents) = parse_canonical_commit(&raw)?;
        let (hdr, body) = split_header_body(&raw);
        let author_line =
            hdr.split(|&b| b == b'\n').find_map(|l| l.strip_prefix(b"author ")).map(|b| sanitize_for_tty(&String::from_utf8_lossy(b))).unwrap_or_default();
        let subject = body.and_then(|b| b.split(|&c| c == b'\n').next()).map(|b| sanitize_for_tty(&String::from_utf8_lossy(b))).unwrap_or_default();
        let wits = if has_witnesses_dir { list_witnesses_for(&repo.witnesses_dir(), &repo.ctx, &oid)?.len() } else { 0 };
        let wit_str = if wits > 0 { format!(" [witnesses: {wits}]") } else { String::new() };
        out.push_str(&format!("commit {}{wit_str}\nAuthor: {author_line}\n\n    {subject}\n\n", to_hex(&oid)));
        cur = parents.first().copied();
        shown += 1;
    }
    Ok(out.trim_end().to_owned())
}

/// Check out a verified `b3_commit` into the working tree and update `B3Index`.
pub fn b3_checkout(repo: &mut B3Repo, rev: &str) -> Result<B3Oid, String> {
    let target = repo.resolve_rev(rev)?;
    let commit_oid = b3_peel_to_commit(repo, &target)?;
    let (_, raw) = repo.read_object(&commit_oid)?;
    let (tree_oid, _) = parse_canonical_commit(&raw)?;
    let files = flatten_tree(&|o| repo.read_object(o), &tree_oid)?;

    let old_index = B3Index::load(&repo.index_path(), &repo.ctx)?;
    for old_path in old_index.entries.keys() {
        if !files.contains_key(old_path) {
            let _ = fs::remove_file(repo.work_tree.join(old_path));
        }
    }

    let mut new_index = B3Index::default();
    let mut open_packs: HashMap<usize, File> = HashMap::new();
    for (rel, (mode, blob_oid)) in files {
        let (kind, bytes) = repo.read_object_cached(&blob_oid, &mut open_packs)?;
        if kind != B3Kind::Blob {
            return Err(format!("checkout entry {rel:?} is {}, not blob", kind.as_str()));
        }
        write_worktree_file(&repo.work_tree, &rel, mode, &bytes)?;
        let (actual_mode, sec, ns, size) = stat_file_meta(&repo.work_tree.join(&rel))?;
        new_index.entries.insert(rel.clone(), IndexEntry { path: rel, mode: actual_mode, mtime_sec: sec, mtime_ns: ns, size, oid: blob_oid });
    }
    new_index.save(&repo.index_path(), &repo.ctx)?;
    Ok(commit_oid)
}

/// Forensic inspection of any revision, 64-hex `b3` OID, prefix, or 40-hex legacy SHA-1 (via `legacy-sha1.map`).
pub fn b3_inspect(repo: &B3Repo, query: &str) -> Result<String, String> {
    let oid = repo.resolve_rev(query)?;
    let (kind, raw) = repo.read_object(&oid)?;
    let lmap = LegacySha1Map::load(&repo.legacy_map_path(), &repo.ctx)?;
    let legacy_str = lmap.lookup_b3(&oid).map(|s| to_hex(&s)).unwrap_or_else(|| "(none)".into());
    let witnesses = list_witnesses_for(&repo.witnesses_dir(), &repo.ctx, &oid)?;

    let mut out = format!(
        "object:      {}\nkind:        {}\nsize:        {} bytes\nlegacy-sha1: {}\nwitnesses:   {}\n",
        to_hex(&oid),
        kind.as_str(),
        raw.len(),
        legacy_str,
        witnesses.len()
    );
    for (i, w) in witnesses.iter().enumerate() {
        let suite = sanitize_for_tty(&String::from_utf8_lossy(&w.suite_tag));
        out.push_str(&format!("  witness[{i}]: suite={suite} bytes={}\n", w.payload.len()));
    }
    match kind {
        B3Kind::Commit => {
            let (tree, parents) = parse_canonical_commit(&raw)?;
            out.push_str(&format!("tree:        {}\n", to_hex(&tree)));
            for (i, p) in parents.iter().enumerate() {
                out.push_str(&format!("parent[{i}]:   {}\n", to_hex(p)));
            }
        }
        B3Kind::Tag => {
            let (target, tk, tname) = parse_canonical_tag(&raw)?;
            out.push_str(&format!("tag:         {}\ntarget:      {} ({})\n", sanitize_for_tty(&tname), to_hex(&target), tk.as_str()));
        }
        B3Kind::Tree => {
            let entries = parse_canonical_tree(&raw)?;
            out.push_str(&format!("entries:     {}\n", entries.len()));
        }
        B3Kind::Blob => {}
    }
    Ok(out.trim_end().to_owned())
}

#[derive(Clone, Debug)]
pub struct B3FsckReport {
    pub packs_checked: usize,
    pub objects_checked: usize,
    pub chunks_checked: usize,
    pub refs_checked: usize,
    pub witnesses_checked: usize,
    pub audit_entries_checked: usize,
    pub pack_failures: Vec<(PathBuf, PackAuditReport)>,
    pub graph_errors: Vec<String>,
}

impl B3FsckReport {
    pub fn is_clean(&self) -> bool {
        self.pack_failures.is_empty() && self.graph_errors.is_empty()
    }

    pub fn format_summary(&self) -> String {
        if self.is_clean() {
            return format!(
                "git-bolt b3-only fsck PASS: {} pack(s), {} chunk(s), {} object(s), {} ref(s), {} witness(es), {} audit entry/entries verified cleanly (zero SHA-1).",
                self.packs_checked, self.chunks_checked, self.objects_checked, self.refs_checked, self.witnesses_checked, self.audit_entries_checked
            );
        }
        let mut out = String::from("git-bolt b3-only fsck FAILED:\n");
        for (path, rep) in &self.pack_failures {
            out.push_str(&format!("  CORRUPT PACK: {}\n", path.display()));
            if !rep.corrupted_chunks.is_empty() {
                out.push_str(&format!("    corrupted 64 KiB chunk(s): {:?}\n", rep.corrupted_chunks));
            }
            for (kind, oid, detail) in &rep.corrupted_objects {
                out.push_str(&format!("    corrupted {} {}: {}\n", kind.as_str(), to_hex(oid), detail));
            }
        }
        for e in &self.graph_errors {
            out.push_str(&format!("  ERROR: {e}\n"));
        }
        out.trim_end().to_owned()
    }
}

/// Full Stage 4 forensic integrity check: verifies EVERY 64 KiB pack chunk, chunk Merkle root,
/// object OID, commit/tree/tag graph edge, detached witness checksum, `B3Index`, `legacy-sha1.map`,
/// and the entire BLAKE3-chained `audit.log`.
pub fn b3_fsck(repo: &B3Repo) -> Result<B3FsckReport, String> {
    let mut rep = B3FsckReport {
        packs_checked: 0,
        objects_checked: 0,
        chunks_checked: 0,
        refs_checked: 0,
        witnesses_checked: 0,
        audit_entries_checked: 0,
        pack_failures: Vec::new(),
        graph_errors: Vec::new(),
    };

    // 1. Audit every B3Pack (chunk-level + object-level).
    for (path, _) in &repo.packs {
        rep.packs_checked += 1;
        match audit_pack(path, &repo.ctx) {
            Ok(pa) => {
                rep.objects_checked += pa.entries_checked;
                rep.chunks_checked += pa.chunks_checked;
                if !pa.is_clean() {
                    rep.pack_failures.push((path.clone(), pa));
                }
            }
            Err(e) => rep.graph_errors.push(format!("pack {}: {e}", path.display())),
        }
    }

    // 2. Verify B3Index, legacy-sha1.map, witnesses, and audit.log chain.
    if let Err(e) = B3Index::load(&repo.index_path(), &repo.ctx) {
        rep.graph_errors.push(e);
    }
    if let Err(e) = LegacySha1Map::load(&repo.legacy_map_path(), &repo.ctx) {
        rep.graph_errors.push(e);
    }
    match list_all_witnesses(&repo.witnesses_dir(), &repo.ctx) {
        Ok(wits) => {
            rep.witnesses_checked = wits.len();
            for w in &wits {
                if !repo.has_object(&w.target_oid) {
                    rep.graph_errors.push(format!("witness references missing target {}", to_hex(&w.target_oid)));
                }
            }
        }
        Err(e) => rep.graph_errors.push(e),
    }
    match verify_and_read_audit_log(&repo.audit_log_path(), &repo.ctx) {
        Ok(entries) => rep.audit_entries_checked = entries.len(),
        Err(e) => rep.graph_errors.push(e),
    }

    // 3. Walk reachability from all refs (checking tree/commit/tag connectivity + optional +blake3- pins).
    let refs = repo.list_refs()?;
    let mut visited_objs: HashSet<B3Oid> = HashSet::new();
    let mut queue: VecDeque<B3Oid> = VecDeque::new();
    for (refname, oid) in &refs {
        rep.refs_checked += 1;
        if let Ok(Some(pin)) = extract_blake3_pin_from_refname(refname) {
            match b3_peel_to_commit(repo, oid) {
                Ok(c) if c == pin => {}
                Ok(c) => rep.graph_errors.push(format!("ref {refname} pins {}, points to {}", to_hex(&pin), to_hex(&c))),
                Err(e) => rep.graph_errors.push(format!("ref {refname}: {e}")),
            }
        }
        if visited_objs.insert(*oid) {
            queue.push_back(*oid);
        }
    }

    while let Some(oid) = queue.pop_front() {
        let (kind, raw) = match repo.read_object(&oid) {
            Ok(v) => v,
            Err(e) => {
                rep.graph_errors.push(e);
                continue;
            }
        };
        match kind {
            B3Kind::Commit => match parse_canonical_commit(&raw) {
                Ok((tree, parents)) => {
                    if visited_objs.insert(tree) {
                        queue.push_back(tree);
                    }
                    for p in parents {
                        if visited_objs.insert(p) {
                            queue.push_back(p);
                        }
                    }
                }
                Err(e) => rep.graph_errors.push(format!("commit {}: {e}", to_hex(&oid))),
            },
            B3Kind::Tree => {
                verify_tree_subtree(repo, &oid, &mut visited_objs, &mut rep.graph_errors);
            }
            B3Kind::Tag => match parse_canonical_tag(&raw) {
                Ok((target, _, _)) => {
                    if visited_objs.insert(target) {
                        queue.push_back(target);
                    }
                }
                Err(e) => rep.graph_errors.push(format!("tag {}: {e}", to_hex(&oid))),
            },
            B3Kind::Blob => {}
        }
    }

    Ok(rep)
}

fn verify_tree_subtree(repo: &B3Repo, root_tree: &B3Oid, visited: &mut HashSet<B3Oid>, errors: &mut Vec<String>) {
    let mut stack: Vec<(B3Oid, usize)> = vec![(*root_tree, 1)];
    while let Some((toid, depth)) = stack.pop() {
        if depth > MAX_TREE_DEPTH {
            errors.push(format!("tree {} exceeds max depth {MAX_TREE_DEPTH}", to_hex(&toid)));
            continue;
        }
        let (kind, raw) = match repo.read_object(&toid) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if kind != B3Kind::Tree {
            errors.push(format!("expected tree {}, got {}", to_hex(&toid), kind.as_str()));
            continue;
        }
        let entries = match parse_canonical_tree(&raw) {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("tree {}: {e}", to_hex(&toid)));
                continue;
            }
        };
        for e in entries {
            match e.target {
                CanonicalTreeTarget::Tree(sub) => {
                    if visited.insert(sub) {
                        stack.push((sub, depth + 1));
                    }
                }
                CanonicalTreeTarget::Blob(b) => {
                    if visited.insert(b) && !repo.has_object(&b) {
                        errors.push(format!("missing blob {} referenced by tree {}", to_hex(&b), to_hex(&toid)));
                    }
                }
                CanonicalTreeTarget::Gitlink(_) => {}
            }
        }
    }
}

/// Collect all reachable objects starting from `roots` inside `src_repo` for `b3-wire` clone/fetch/push.
pub fn collect_reachable_objects(src_repo: &B3Repo, roots: &[B3Oid], skip: &HashSet<B3Oid>) -> Result<(Vec<B3Object>, Vec<DetachedWitness>), String> {
    let mut visited: HashSet<B3Oid> = skip.clone();
    let mut queue: VecDeque<B3Oid> = VecDeque::new();
    for &r in roots {
        if visited.insert(r) {
            queue.push_back(r);
        }
    }
    let mut objects = Vec::new();
    let mut witnesses = Vec::new();
    let mut open_packs: HashMap<usize, File> = HashMap::new();
    let has_witnesses_dir = src_repo.witnesses_dir().exists() && fs::read_dir(src_repo.witnesses_dir()).ok().is_some_and(|mut d| d.next().is_some());
    while let Some(oid) = queue.pop_front() {
        let (kind, raw) = src_repo.read_object_cached(&oid, &mut open_packs)?;
        match kind {
            B3Kind::Commit => {
                let (tree, parents) = parse_canonical_commit(&raw)?;
                if visited.insert(tree) {
                    queue.push_back(tree);
                }
                for p in parents {
                    if visited.insert(p) {
                        queue.push_back(p);
                    }
                }
            }
            B3Kind::Tree => {
                for e in parse_canonical_tree(&raw)? {
                    match e.target {
                        CanonicalTreeTarget::Tree(sub) | CanonicalTreeTarget::Blob(sub) => {
                            if visited.insert(sub) {
                                queue.push_back(sub);
                            }
                        }
                        CanonicalTreeTarget::Gitlink(_) => {}
                    }
                }
            }
            B3Kind::Tag => {
                let (target, _, _) = parse_canonical_tag(&raw)?;
                if visited.insert(target) {
                    queue.push_back(target);
                }
            }
            B3Kind::Blob => {}
        }
        if has_witnesses_dir {
            witnesses.extend(list_witnesses_for(&src_repo.witnesses_dir(), &src_repo.ctx, &oid)?);
        }
        objects.push((kind, oid, raw));
    }
    Ok((objects, witnesses))
}

/// Clone a Stage 4 (`b3-only`) repository over `b3-wire` v1 (chunk-verified, zero SHA-1!).
pub fn b3_clone(src_dir: &Path, dst_dir: &Path) -> Result<String, String> {
    let src = B3Repo::open(src_dir)?;
    let refs = src.list_refs()?;
    let ref_vec: Vec<(String, B3Oid)> = refs.iter().map(|(k, &v)| (k.clone(), v)).collect();
    let roots: Vec<B3Oid> = refs.values().copied().collect();
    let (objects, witnesses) = collect_reachable_objects(&src, &roots, &HashSet::new())?;
    let (wire_bytes, _) = encode_wire_bundle(&src.ctx, &ref_vec, &objects, &witnesses)?;

    let mut dst = B3Repo::init(dst_dir)?;
    let bundle = decode_and_verify_wire_bundle(&wire_bytes, &dst.ctx)?;
    dst.install_verified_pack(&bundle.pack_root, &bundle.pack_bytes)?;
    for w in &bundle.witnesses {
        write_witness(&dst.witnesses_dir(), &dst.ctx, w)?;
    }

    let src_label = format!("clone:{}", src.work_tree.display());
    for (rname, oid) in &bundle.refs {
        dst.update_ref(rname, oid, "clone", &src_label)?;
    }
    // Sync HEAD symbolic target and check out working tree if HEAD resolves.
    let head_target = src.head_ref()?;
    if head_target.starts_with("refs/") {
        fs::write(dst.git_dir.join("HEAD"), format!("ref: {head_target}\n")).map_err(|e| format!("write HEAD: {e}"))?;
    }
    if src.legacy_map_path().exists() {
        let lmap = LegacySha1Map::load(&src.legacy_map_path(), &src.ctx)?;
        lmap.save(&dst.legacy_map_path(), &dst.ctx)?;
    }
    if dst.read_ref("HEAD")?.is_some() {
        b3_checkout(&mut dst, "HEAD")?;
    }
    Ok(format!(
        "Cloned Stage 4 b3-only repo ({} object(s), {} ref(s), {} witness(es); chunk-verified).",
        objects.len(),
        bundle.refs.len(),
        bundle.witnesses.len()
    ))
}

/// Fetch new objects/refs from another Stage 4 repository over `b3-wire` v1 into `refs/remotes/origin/*`.
pub fn b3_fetch(dst: &mut B3Repo, src_dir: &Path) -> Result<String, String> {
    let src = B3Repo::open(src_dir)?;
    let refs = src.list_refs()?;
    let ref_vec: Vec<(String, B3Oid)> = refs.iter().map(|(k, &v)| (k.clone(), v)).collect();
    let roots: Vec<B3Oid> = refs.values().copied().collect();
    let have: HashSet<B3Oid> = dst.obj_map.keys().copied().collect();
    let (objects, witnesses) = collect_reachable_objects(&src, &roots, &have)?;
    let (wire_bytes, _) = encode_wire_bundle(&src.ctx, &ref_vec, &objects, &witnesses)?;

    let bundle = decode_and_verify_wire_bundle(&wire_bytes, &dst.ctx)?;
    if !objects.is_empty() {
        dst.install_verified_pack(&bundle.pack_root, &bundle.pack_bytes)?;
    }
    for w in &bundle.witnesses {
        write_witness(&dst.witnesses_dir(), &dst.ctx, w)?;
    }
    let src_label = format!("fetch:{}", src.work_tree.display());
    let mut updated = 0usize;
    for (rname, oid) in &bundle.refs {
        let dst_ref = if let Some(branch) = rname.strip_prefix("refs/heads/") {
            format!("refs/remotes/origin/{branch}")
        } else if rname.starts_with("refs/tags/") {
            rname.clone()
        } else {
            continue;
        };
        if dst.read_ref(&dst_ref)? != Some(*oid) {
            dst.update_ref(&dst_ref, oid, "fetch", &src_label)?;
            updated += 1;
        }
    }
    Ok(format!("Fetched {} new object(s), updated {} ref(s) over b3-wire v1.", objects.len(), updated))
}

/// Push a branch/tag from `src` to `dst_dir` over chunk-verified `b3-wire` v1.
pub fn b3_push(src: &B3Repo, dst_dir: &Path, refname: &str) -> Result<String, String> {
    let full_ref = if refname.starts_with("refs/") { refname.to_owned() } else { format!("refs/heads/{refname}") };
    let tip = src.read_ref(&full_ref)?.ok_or_else(|| format!("ref {full_ref} does not exist"))?;
    let mut dst = B3Repo::open(dst_dir)?;
    let have: HashSet<B3Oid> = dst.obj_map.keys().copied().collect();
    let (objects, witnesses) = collect_reachable_objects(src, &[tip], &have)?;
    let (wire_bytes, _) = encode_wire_bundle(&src.ctx, &[(full_ref.clone(), tip)], &objects, &witnesses)?;

    let bundle = decode_and_verify_wire_bundle(&wire_bytes, &dst.ctx)?;
    if !objects.is_empty() {
        dst.install_verified_pack(&bundle.pack_root, &bundle.pack_bytes)?;
    }
    for w in &bundle.witnesses {
        write_witness(&dst.witnesses_dir(), &dst.ctx, w)?;
    }
    let src_label = format!("push:{}", src.work_tree.display());
    dst.update_ref(&full_ref, &tip, "push", &src_label)?;
    Ok(format!("Pushed {full_ref} -> {} ({} new object(s)) over b3-wire v1.", to_hex(&tip), objects.len()))
}

/// Remediation: isolate any corrupted packs into `.git/bolt/quarantine/` (preserving forensic evidence)
/// and optionally roll back a ref to its previous verified `audit.log` target.
pub fn b3_quarantine(repo: &mut B3Repo, rollback_ref: Option<&str>) -> Result<String, String> {
    let audit = b3_fsck(repo)?;
    let qdir = repo.quarantine_dir();
    fs::create_dir_all(&qdir).map_err(|e| format!("create quarantine dir: {e}"))?;
    let mut moved = 0usize;
    for (bad_pack, _) in &audit.pack_failures {
        if let Some(fname) = bad_pack.file_name() {
            let dest = qdir.join(fname);
            fs::rename(bad_pack, &dest).map_err(|e| format!("quarantine {}: {e}", bad_pack.display()))?;
            moved += 1;
        }
    }
    repo.reload_packs()?;

    let mut rollback_msg = String::new();
    if let Some(rname) = rollback_ref {
        let full_ref = if rname.starts_with("refs/") { rname.to_owned() } else { format!("refs/heads/{rname}") };
        let entries = verify_and_read_audit_log(&repo.audit_log_path(), &repo.ctx)?;
        let prev_oid = entries
            .iter()
            .rev()
            .find(|e| e.refname == full_ref && e.old_b3 != ZERO_B3)
            .map(|e| e.old_b3)
            .ok_or_else(|| format!("no prior audit.log target found for {full_ref}"))?;
        repo.update_ref(&full_ref, &prev_oid, "quarantine-rollback", "local")?;
        rollback_msg = format!("; rolled back {full_ref} -> {}", to_hex(&prev_oid));
    }

    Ok(format!("Quarantined {moved} corrupted pack(s) into {}{rollback_msg}.", qdir.display()))
}

/// Remediation: quarantine any corrupted packs and surgically re-fetch missing objects and witnesses
/// from a clean Stage 4 mirror by verified BLAKE3 OID, then verify full `b3_fsck` passes.
pub fn b3_repair(repo: &mut B3Repo, mirror_dir: &Path) -> Result<String, String> {
    let _ = b3_quarantine(repo, None)?;
    let mirror = B3Repo::open(mirror_dir)?;
    let refs = repo.list_refs()?;
    let roots: Vec<B3Oid> = refs.values().copied().collect();
    let have: HashSet<B3Oid> = repo.obj_map.keys().copied().collect();
    let (missing_objs, witnesses) = collect_reachable_objects(&mirror, &roots, &have)?;
    let recovered = missing_objs.len();
    if !missing_objs.is_empty() {
        let (wire_bytes, _) = encode_wire_bundle(&mirror.ctx, &[], &missing_objs, &witnesses)?;
        let bundle = decode_and_verify_wire_bundle(&wire_bytes, &repo.ctx)?;
        repo.install_verified_pack(&bundle.pack_root, &bundle.pack_bytes)?;
        for w in &bundle.witnesses {
            write_witness(&repo.witnesses_dir(), &repo.ctx, w)?;
        }
    }
    let post = b3_fsck(repo)?;
    if !post.is_clean() {
        return Err(format!("repair completed fetch ({recovered} objects) but fsck still failed:\n{}", post.format_summary()));
    }
    Ok(format!("Repaired Stage 4 repo cleanly from {}: recovered {recovered} verified object(s); fsck PASS.", mirror.work_tree.display()))
}
