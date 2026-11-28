//! Deterministic Stage 3 -> Stage 4 (`b3-only` mode) one-way repository upgrade (`SPEC.md §6.7`).
//!
//! Runs the final SHA-1 read ever:
//! 1. Verifies every reachable carrying commit's BLAKE3 tree + parent chain in the stock Git repo.
//! 2. Converts every reachable blob, tree, commit, and annotated tag directly into its exact
//!    canonical Stage 4 (`b3-only`) representation — preserving 100% identical `b3_blob`, `b3_tree`,
//!    `b3_commit`, and `b3_tag` OIDs.
//! 3. Extracts any existing `gpgsig` / signed-tag armor verbatim into Stage 4's detached binary
//!    `WitnessStore` (`SUITE_LEGACY_GPGSIG`).
//! 4. Builds the static read-only `legacy-sha1.map` (`legacy_sha1 -> b3_commit`) and computes the
//!    deterministic 64-hex Cutover Manifest Digest (`CTX_MANIFEST`).
//! 5. On live cutover (`!dry_run`), writes the complete Stage 4 repository (`extensions.objectFormat = blake3`,
//!    `B3Pack`, `WitnessStore`, `B3Index`, `legacy-sha1.map`, refs, `HEAD`, `audit.log`) and runs
//!    full `b3_fsck` before returning.

use crate::b3_store::B3Repo;
use crate::b3_store::audit::LegacySha1Map;
use crate::b3_store::ops::{b3_checkout, b3_fsck};
use crate::b3_store::witness::{DetachedWitness, SUITE_LEGACY_GPGSIG, write_witness};
use crate::canonical::{
    B3Kind, B3Oid, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, build_canonical_commit, encode_canonical_tree, extract_raw_gpgsig,
};
use crate::git::{GitRepo, ObjKind, Oid, parse_git_tree, parse_tag_target};
use crate::hex::to_hex;
use crate::overlay::{CommitClass, DigestCache, GitlinkMap, canonicalize_git_tag, compute_commit_digest, parse_commit, peel_to_commit, verify_commit_chain};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct UpgradeReport {
    pub dry_run: bool,
    pub manifest_digest: B3Oid,
    pub refs_migrated: usize,
    pub blobs_migrated: usize,
    pub trees_migrated: usize,
    pub commits_migrated: usize,
    pub tags_migrated: usize,
    pub witnesses_preserved: usize,
    pub unresolved_legacy_submodules: usize,
}

impl UpgradeReport {
    pub fn format_summary(&self) -> String {
        let mode = if self.dry_run { "DRY-RUN PREFLIGHT" } else { "COMPLETED (Stage 4 b3-only active; zero SHA-1)" };
        format!(
            "git-bolt upgrade --b3-only {mode}\n  manifest:   {}\n  refs:       {}\n  objects:    {} blob(s), {} tree(s), {} commit(s), {} tag(s)\n  witnesses:  {} preserved\n  submodules: {} legacy SHA-1 gitlink(s)",
            to_hex(&self.manifest_digest),
            self.refs_migrated,
            self.blobs_migrated,
            self.trees_migrated,
            self.commits_migrated,
            self.tags_migrated,
            self.witnesses_preserved,
            self.unresolved_legacy_submodules
        )
    }
}

/// Run Stage 3 -> Stage 4 preflight (`dry_run = true`) or conversion (`dry_run = false`) into `output_dir`.
/// When `output_dir` is `None` and `!dry_run`, upgrades `repo_dir` in-place (archiving legacy `.git/objects`
/// into `.git/bolt/legacy-sha1-objects-archive` before activating `extensions.objectFormat = blake3`).
pub fn upgrade_to_b3_only(repo_dir: &Path, dry_run: bool, output_dir: Option<&Path>) -> Result<UpgradeReport, String> {
    let mut git_repo = GitRepo::open(Some(repo_dir))?;
    let ctx = ContextKeys::new();
    let refs = git_repo.for_each_ref(None)?;
    if refs.is_empty() {
        return Err("cannot upgrade empty repository with zero refs".into());
    }

    // 1. Verify every ref's BLAKE3 chain before converting.
    for (refname, oid) in &refs {
        if let Ok(commit_oid) = peel_to_commit(&mut git_repo, oid) {
            verify_commit_chain(&mut git_repo, &ctx, &commit_oid, None, true, false)
                .map_err(|e| format!("preflight failed at ref {refname}: {}", e.message))?;
        }
    }

    // 2. Collect all reachable objects, convert to canonical Stage 4 bytes, and collect witnesses + legacy map.
    let mut cache = DigestCache::memory_only();
    let mut b3_objects: BTreeMap<B3Oid, (B3Kind, Vec<u8>)> = BTreeMap::new();
    let mut sha1_to_b3_commits: Vec<(Oid, B3Oid)> = Vec::new();
    let mut witnesses: Vec<DetachedWitness> = Vec::new();
    let mut migrated_refs: BTreeMap<String, B3Oid> = BTreeMap::new();
    let mut unresolved_legacy_submodules: HashSet<Oid> = HashSet::new();

    let mut seen_commits: HashSet<Oid> = HashSet::new();
    let mut commit_queue: VecDeque<Oid> = VecDeque::new();
    let mut seen_tags: HashSet<Oid> = HashSet::new();
    let mut tag_queue: VecDeque<Oid> = VecDeque::new();

    // Classify ref targets first.
    for (refname, oid) in &refs {
        let (kind, raw) = git_repo.read_object(oid).map_err(|e| e.message)?;
        match kind {
            ObjKind::Commit => {
                let b3 = compute_commit_digest(&mut git_repo, &ctx, oid, &mut cache).map_err(|e| e.message)?;
                migrated_refs.insert(refname.clone(), b3);
                if seen_commits.insert(*oid) {
                    commit_queue.push_back(*oid);
                }
            }
            ObjKind::Tag => {
                let ctag = canonicalize_git_tag(&mut git_repo, &ctx, &raw, &mut cache).map_err(|e| e.message)?;
                migrated_refs.insert(refname.clone(), ctag.oid);
                if seen_tags.insert(*oid) {
                    tag_queue.push_back(*oid);
                }
            }
            _ => {}
        }
    }

    // Drain annotated tags (including nested tags) -> convert & enqueue target commits.
    while let Some(tid) = tag_queue.pop_front() {
        let (_, raw) = git_repo.read_object(&tid).map_err(|e| e.message)?;
        let ctag = canonicalize_git_tag(&mut git_repo, &ctx, &raw, &mut cache).map_err(|e| e.message)?;
        b3_objects.entry(ctag.oid).or_insert((B3Kind::Tag, ctag.bytes));
        if let Some(sig) = ctag.trailing_sig {
            witnesses.push(DetachedWitness { target_kind: B3Kind::Tag, target_oid: ctag.oid, suite_tag: SUITE_LEGACY_GPGSIG, payload: sig });
        }
        let (target_oid, target_kind) = parse_tag_target(&raw)?;
        match target_kind {
            ObjKind::Commit if seen_commits.insert(target_oid) => {
                commit_queue.push_back(target_oid);
            }
            ObjKind::Tag if seen_tags.insert(target_oid) => {
                tag_queue.push_back(target_oid);
            }
            _ => {}
        }
    }

    // Drain all reachable commits -> convert trees + blobs + canonical commits + preserve gpgsig witnesses.
    let mut converted_plain_trees: HashMap<Oid, B3Oid> = HashMap::new();
    while let Some(cid) = commit_queue.pop_front() {
        let (_, raw) = git_repo.read_object(&cid).map_err(|e| e.message)?;
        let parsed = parse_commit(raw).map_err(|e| e.message)?;
        let gitlinks = match &parsed.class {
            CommitClass::Carrying { gitlinks, .. } => gitlinks.clone(),
            CommitClass::Plain | CommitClass::Stale => GitlinkMap::new(),
        };
        let tree_b3 = convert_tree_recursive(
            &mut git_repo,
            &ctx,
            &parsed.tree,
            &gitlinks,
            &mut converted_plain_trees,
            &mut b3_objects,
            &mut unresolved_legacy_submodules,
        )?;
        let mut parent_b3s = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let pb3 = compute_commit_digest(&mut git_repo, &ctx, pid, &mut cache).map_err(|e| e.message)?;
            parent_b3s.push(pb3);
            if seen_commits.insert(*pid) {
                commit_queue.push_back(*pid);
            }
        }
        let canon_commit = build_canonical_commit(&tree_b3, &parent_b3s, &parsed.raw);
        let commit_b3 = ctx.hash_commit(&canon_commit);
        b3_objects.entry(commit_b3).or_insert((B3Kind::Commit, canon_commit));
        sha1_to_b3_commits.push((cid, commit_b3));

        if let Some(gpgsig) = extract_raw_gpgsig(&parsed.raw) {
            witnesses.push(DetachedWitness { target_kind: B3Kind::Commit, target_oid: commit_b3, suite_tag: SUITE_LEGACY_GPGSIG, payload: gpgsig });
        }
    }

    let legacy_map = LegacySha1Map::from_pairs(sha1_to_b3_commits);
    witnesses.sort_by(|a, b| (a.target_oid, a.suite_tag, &a.payload).cmp(&(b.target_oid, b.suite_tag, &b.payload)));
    witnesses.dedup();

    // 3. Compute deterministic Cutover Manifest Digest (SPEC.md §6.7).
    let manifest_digest = compute_cutover_manifest(&ctx, &migrated_refs, &witnesses, &legacy_map);

    let (mut blobs_n, mut trees_n, mut commits_n, mut tags_n) = (0usize, 0usize, 0usize, 0usize);
    for (k, _) in b3_objects.values() {
        match k {
            B3Kind::Blob => blobs_n += 1,
            B3Kind::Tree => trees_n += 1,
            B3Kind::Commit => commits_n += 1,
            B3Kind::Tag => tags_n += 1,
        }
    }

    let report = UpgradeReport {
        dry_run,
        manifest_digest,
        refs_migrated: migrated_refs.len(),
        blobs_migrated: blobs_n,
        trees_migrated: trees_n,
        commits_migrated: commits_n,
        tags_migrated: tags_n,
        witnesses_preserved: witnesses.len(),
        unresolved_legacy_submodules: unresolved_legacy_submodules.len(),
    };

    if dry_run {
        return Ok(report);
    }

    // Determine HEAD symbolic ref before closing legacy GitRepo.
    let head_sym =
        git_repo.run_output(["symbolic-ref", "-q", "HEAD"]).ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    drop(git_repo);

    // 4. Write the native Stage 4 (`b3-only`) repository!
    let target_dir = match output_dir {
        Some(out) => {
            fs::create_dir_all(out).map_err(|e| format!("create output dir {}: {e}", out.display()))?;
            out.to_path_buf()
        }
        None => {
            // In-place cutover: archive legacy SHA-1 objects & index inside `.git/bolt/legacy-sha1-archive`
            // so legacy stock Git never touches them and forensic rollback remains possible if needed.
            let git_dir = repo_dir.join(".git");
            let archive_dir = git_dir.join("bolt").join("legacy-sha1-archive");
            fs::create_dir_all(&archive_dir).map_err(|e| format!("create legacy archive dir: {e}"))?;
            for legacy_item in ["objects", "index", "packed-refs", "refs"] {
                let src = git_dir.join(legacy_item);
                if src.exists() {
                    let dst = archive_dir.join(legacy_item);
                    let _ = fs::remove_dir_all(&dst);
                    let _ = fs::remove_file(&dst);
                    fs::rename(&src, &dst).map_err(|e| format!("archive legacy {legacy_item}: {e}"))?;
                }
            }
            repo_dir.to_path_buf()
        }
    };

    let mut b3_repo = B3Repo::init(&target_dir)?;
    let obj_vec: Vec<(B3Kind, B3Oid, Vec<u8>)> = b3_objects.into_iter().map(|(oid, (k, raw))| (k, oid, raw)).collect();
    b3_repo.write_objects_pack(&obj_vec)?;
    for w in &witnesses {
        write_witness(&b3_repo.witnesses_dir(), &b3_repo.ctx, w)?;
    }
    legacy_map.save(&b3_repo.legacy_map_path(), &b3_repo.ctx)?;

    let src_label = format!("upgrade-b3-only:manifest={}", to_hex(&manifest_digest));
    for (rname, oid) in &migrated_refs {
        b3_repo.update_ref(rname, oid, "upgrade-b3-only", &src_label)?;
    }
    if let Some(sym) = head_sym
        && sym.starts_with("refs/")
    {
        fs::write(b3_repo.git_dir.join("HEAD"), format!("ref: {sym}\n")).map_err(|e| format!("write HEAD: {e}"))?;
    }
    if b3_repo.read_ref("HEAD")?.is_some() {
        b3_checkout(&mut b3_repo, "HEAD")?;
    }

    // 5. Run full Stage 4 `b3_fsck` on the freshly upgraded repository before succeeding!
    let fsck = b3_fsck(&b3_repo)?;
    if !fsck.is_clean() {
        return Err(format!("post-upgrade Stage 4 fsck failed:\n{}", fsck.format_summary()));
    }

    Ok(report)
}

fn convert_tree_recursive(
    git_repo: &mut GitRepo,
    ctx: &ContextKeys,
    tree_oid: &Oid,
    gitlinks: &GitlinkMap,
    plain_cache: &mut HashMap<Oid, B3Oid>,
    out_objects: &mut BTreeMap<B3Oid, (B3Kind, Vec<u8>)>,
    unresolved_submodules: &mut HashSet<Oid>,
) -> Result<B3Oid, String> {
    let use_plain = gitlinks.is_empty();
    if use_plain && let Some(&b3) = plain_cache.get(tree_oid) {
        return Ok(b3);
    }
    let (kind, raw) = git_repo.read_object(tree_oid).map_err(|e| e.message)?;
    if kind != ObjKind::Tree {
        return Err(format!("expected tree {}, got {}", to_hex(tree_oid), kind.as_str()));
    }
    let entries = parse_git_tree(&raw)?;
    let mut canon_entries = Vec::with_capacity(entries.len());
    for e in entries {
        if e.is_dir {
            let sub_b3 = convert_tree_recursive(git_repo, ctx, &e.oid, gitlinks, plain_cache, out_objects, unresolved_submodules)?;
            canon_entries.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree(sub_b3) });
        } else if e.is_gitlink {
            let gt = match gitlinks.get(&e.oid) {
                Some(&b3) => GitlinkTarget::Blake3(b3),
                None => {
                    unresolved_submodules.insert(e.oid);
                    GitlinkTarget::LegacySha1(e.oid)
                }
            };
            canon_entries.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Gitlink(gt) });
        } else {
            let (bk, blob_bytes) = git_repo.read_object(&e.oid).map_err(|er| er.message)?;
            if bk != ObjKind::Blob {
                return Err(format!("expected blob {}, got {}", to_hex(&e.oid), bk.as_str()));
            }
            let blob_b3 = ctx.hash_file(&blob_bytes);
            out_objects.entry(blob_b3).or_insert((B3Kind::Blob, blob_bytes));
            canon_entries.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Blob(blob_b3) });
        }
    }
    let encoded = encode_canonical_tree(&canon_entries)?;
    let tree_b3 = ctx.hash_dir(&encoded);
    out_objects.entry(tree_b3).or_insert((B3Kind::Tree, encoded));
    if use_plain {
        plain_cache.insert(*tree_oid, tree_b3);
    }
    Ok(tree_b3)
}

fn compute_cutover_manifest(ctx: &ContextKeys, refs: &BTreeMap<String, B3Oid>, witnesses: &[DetachedWitness], legacy_map: &LegacySha1Map) -> B3Oid {
    let mut buf = Vec::with_capacity(refs.len() * 64 + witnesses.len() * 64 + legacy_map.entries.len() * 52 + 32);
    buf.extend_from_slice(&u32::try_from(refs.len()).unwrap().to_le_bytes());
    for (rname, oid) in refs {
        let rb = rname.as_bytes();
        buf.extend_from_slice(&u32::try_from(rb.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(rb);
        buf.extend_from_slice(oid);
    }
    buf.extend_from_slice(&u32::try_from(witnesses.len()).unwrap().to_le_bytes());
    for w in witnesses {
        buf.push(w.target_kind as u8);
        buf.extend_from_slice(&w.target_oid);
        buf.extend_from_slice(&w.suite_tag);
        buf.extend_from_slice(&u32::try_from(w.payload.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&w.payload);
    }
    buf.extend_from_slice(&u32::try_from(legacy_map.entries.len()).unwrap().to_le_bytes());
    for (sha1, b3) in &legacy_map.entries {
        buf.extend_from_slice(sha1);
        buf.extend_from_slice(b3);
    }
    ctx.hash_manifest(&buf)
}
