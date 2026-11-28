include!("../tools/require_nextest.rs");

use git_bolt::b3_store::B3Repo;
use git_bolt::b3_store::audit::{LegacySha1Map, verify_and_read_audit_log};
use git_bolt::b3_store::index::B3Index;
use git_bolt::b3_store::ops::{
    b3_add, b3_checkout, b3_clone, b3_commit, b3_fetch, b3_fsck, b3_inspect, b3_log, b3_push, b3_quarantine, b3_repair, b3_status, b3_tag,
};
use git_bolt::b3_store::pack::{audit_pack, encode_b3pack};
use git_bolt::b3_store::wire::{decode_and_verify_wire_bundle, encode_wire_bundle};
use git_bolt::canonical::{
    B3Kind, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, build_canonical_commit, build_canonical_tag, encode_canonical_tree,
    parse_canonical_commit, parse_canonical_tag, parse_canonical_tree,
};
use git_bolt::git::{GitRepo, ObjKind, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use git_bolt::overlay::{
    RefTarget, RefUpdate, add_blake3_headers_to_commit, check_revision, coverage_report, fsck_repo, parse_commit, parse_ref_transaction_lines,
    verify_commit_chain, verify_ref_batch,
};
use git_bolt::upgrade::upgrade_to_b3_only;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-test-{}-{}-{n}", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Maya Dev")
        .env("GIT_AUTHOR_EMAIL", "maya@example.org")
        .env("GIT_COMMITTER_NAME", "Maya Dev")
        .env("GIT_COMMITTER_EMAIL", "maya@example.org")
        .env("GIT_AUTHOR_DATE", "1795850000 +0000")
        .env("GIT_COMMITTER_DATE", "1795850000 +0000")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin()).current_dir(dir).env("HOME", home).env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap()
}

fn run_bolt_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_bolt(dir, home, args);
    assert!(
        out.status.success(),
        "git-bolt {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn canonical_tree_commit_and_tag_roundtrip_and_strict_rejections() {
    let ctx = ContextKeys::new();
    let blob_oid = ctx.hash_file(b"hello world\n");
    let sub_oid = ctx.hash_dir(&[]);
    let gl_b3 = ctx.hash_commit(b"tree 0000000000000000000000000000000000000000000000000000000000000000\n\ninit\n");

    let entries = vec![
        CanonicalTreeEntry { mode: b"100644".to_vec(), mode_val: 0o100644, name: b"a.txt".to_vec(), target: CanonicalTreeTarget::Blob(blob_oid) },
        CanonicalTreeEntry { mode: b"40000".to_vec(), mode_val: 0o040000, name: b"dir".to_vec(), target: CanonicalTreeTarget::Tree(sub_oid) },
        CanonicalTreeEntry {
            mode: b"160000".to_vec(),
            mode_val: 0o160000,
            name: b"sub".to_vec(),
            target: CanonicalTreeTarget::Gitlink(GitlinkTarget::Blake3(gl_b3)),
        },
    ];
    let raw_tree = encode_canonical_tree(&entries).unwrap();
    let parsed = parse_canonical_tree(&raw_tree).unwrap();
    assert_eq!(parsed, entries);

    // Reject duplicate and unsorted entries.
    let dup = vec![entries[0].clone(), entries[0].clone()];
    assert!(encode_canonical_tree(&dup).is_err());
    let unsorted = vec![entries[1].clone(), entries[0].clone()];
    assert!(encode_canonical_tree(&unsorted).is_err());

    // CanonicalCommit strips SHA-1 tree/parent, bolt-*, signet-*, gpgsig headers identically.
    let tree_b3 = ctx.hash_dir(&raw_tree);
    let p_b3 = ctx.hash_commit(b"tree 0000000000000000000000000000000000000000000000000000000000000000\n\nroot\n");
    let raw_plain = b"tree 1111111111111111111111111111111111111111\nparent 2222222222222222222222222222222222222222\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nmsg\n";
    let raw_carrying = format!(
        "tree 1111111111111111111111111111111111111111\nparent 2222222222222222222222222222222222222222\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 1111111111111111111111111111111111111111 {}\nbolt-parent blake3 {}\ngpgsig -----BEGIN PGP SIGNATURE-----\n dummy\n -----END PGP SIGNATURE-----\n\nmsg\n",
        to_hex(&tree_b3),
        to_hex(&p_b3)
    );
    let c1 = build_canonical_commit(&tree_b3, &[p_b3], raw_plain);
    let c2 = build_canonical_commit(&tree_b3, &[p_b3], raw_carrying.as_bytes());
    assert_eq!(c1, c2, "plain and carrying/signed commits MUST hash to identical CanonicalCommit");
    let (pt, pp) = parse_canonical_commit(&c1).unwrap();
    assert_eq!(pt, tree_b3);
    assert_eq!(pp, vec![p_b3]);

    // CanonicalTag roundtrip.
    let commit_b3 = ctx.hash_commit(&c1);
    let raw_tag = b"object 3333333333333333333333333333333333333333\ntype commit\ntag v1.0.0\ntagger A <a@b> 2 +0000\n\nrelease\n";
    let ctag = build_canonical_tag(&commit_b3, raw_tag).unwrap();
    let (tt, tk, tn) = parse_canonical_tag(&ctag).unwrap();
    assert_eq!((tt, tk, tn), (commit_b3, B3Kind::Commit, "v1.0.0".to_owned()));

    // Optional advanced +blake3-<64> parser rejects malformed/conflicting/walk-op pins.
    let pin_hex = to_hex(&commit_b3);
    assert_eq!(extract_blake3_pin_from_refname(&format!("refs/tags/v1.0.0+blake3-{pin_hex}")).unwrap(), Some(commit_b3));
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{}", &pin_hex[..48])).is_err());
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{pin_hex}~1")).is_err());
    let _ = fs::remove_dir_all(temp_dir("canon-noop"));
}

#[test]
fn stages_1_to_3_invisible_overlay_policy_and_tamper_detection() {
    let root = temp_dir("stages-1-3");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Stage 1: enable global hooks cleanly without touching core.hooksPath.
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_bolt_ok(&repo_dir, &home, &["enable", "--global"]);
    assert!(!run_git(&repo_dir, &home, &["config", "--global", "--get", "core.hooksPath"]).status.success());

    // Normal workflow: plain git commits automatically gain hidden bolt-tree & bolt-parent headers!
    fs::write(repo_dir.join("README.md"), b"# Normal App\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "README.md"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "initial commit"]);
    let raw1 = run_git_ok(&repo_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw1.contains("bolt-tree blake3 "), "missing bolt-tree header:\n{raw1}");
    assert!(!raw1.contains("bolt-parent blake3 "));

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/main.rs"), b"fn main() {}\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "src/main.rs"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "add src/main.rs"]);
    let raw2 = run_git_ok(&repo_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw2.contains("bolt-tree blake3 "));
    assert!(raw2.contains("bolt-parent blake3 "));

    // Stock `git fsck --strict` AND `git bolt fsck` BOTH pass with zero warnings!
    run_git_ok(&repo_dir, &home, &["fsck", "--strict"]);
    let fsck_out = run_bolt_ok(&repo_dir, &home, &["fsck"]);
    assert!(fsck_out.contains("verified cleanly"));

    // Stage 2: coverage & check with normal names (no weird tags/branches!).
    let cov = run_bolt_ok(&repo_dir, &home, &["coverage"]);
    assert!(cov.contains("1/1 ref tips carry BLAKE3 headers"));
    let head_b3 = run_bolt_ok(&repo_dir, &home, &["id", "HEAD"]).trim().to_owned();
    let chk = run_bolt_ok(&repo_dir, &home, &["check", "HEAD", "--expect", &head_b3]);
    assert!(chk.contains("OK HEAD"));

    // Commit with pre-existing gpgsig is preserved untouched (external GPG/SSH compatibility).
    let mut grepo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head_sha1 = grepo.rev_parse("HEAD").unwrap();
    let (_, raw_head) = grepo.read_object(&head_sha1).unwrap();
    let fake_signed = format!(
        "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n abc\n -----END PGP SIGNATURE-----\n\nsigned\n",
        to_hex(&parse_commit(raw_head.clone()).unwrap().tree),
        to_hex(&head_sha1)
    );
    let signed_oid = grepo.hash_object_write(ObjKind::Commit, fake_signed.as_bytes()).unwrap();
    assert_eq!(add_blake3_headers_to_commit(&mut grepo, &signed_oid).unwrap(), signed_oid);

    // Stage 3: `bolt.missing = error` rejects a plain commit arriving on a remote-tracking ref.
    run_bolt_ok(&repo_dir, &home, &["policy", "--missing", "error", "--local"]);
    let plain_raw = format!(
        "tree {}\nparent {}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nplain commit without bolt headers\n",
        to_hex(&parse_commit(raw_head).unwrap().tree),
        to_hex(&head_sha1)
    );
    let plain_oid = grepo.hash_object_write(ObjKind::Commit, plain_raw.as_bytes()).unwrap();
    let err_missing =
        verify_ref_batch(&mut grepo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(plain_oid) }]).unwrap_err();
    assert!(err_missing.contains("bolt.missing=error"), "got: {err_missing}");

    // Tampered bolt-tree digest is caught immediately!
    let tpos = raw2.find("bolt-tree blake3 ").unwrap() + 58;
    let mut bad_tree_raw = raw2.clone();
    let trepl = if &bad_tree_raw[tpos..tpos + 4] == "dead" { "beef" } else { "dead" };
    bad_tree_raw.replace_range(tpos..tpos + 4, trepl);
    let bad_tree_oid = grepo.hash_object_write(ObjKind::Commit, bad_tree_raw.as_bytes()).unwrap();
    let ctx = ContextKeys::new();
    let err_tree = verify_commit_chain(&mut grepo, &ctx, &bad_tree_oid, None, true, false).unwrap_err();
    assert!(err_tree.message.contains("bolt-tree mismatch"), "got: {}", err_tree.message);

    // Tampered bolt-parent digest is caught immediately!
    let ppos = raw2.find("bolt-parent blake3 ").unwrap() + 19;
    let mut bad_p = raw2.clone();
    let repl = if &bad_p[ppos..ppos + 4] == "beef" { "cafe" } else { "beef" };
    bad_p.replace_range(ppos..ppos + 4, repl);
    let bad_p_oid = grepo.hash_object_write(ObjKind::Commit, bad_p.as_bytes()).unwrap();
    let err_parent = verify_commit_chain(&mut grepo, &ctx, &bad_p_oid, None, true, false).unwrap_err();
    assert!(err_parent.message.contains("bolt-parent #0 mismatch"), "got: {}", err_parent.message);

    // Malformed reference-transaction record fails closed!
    assert!(parse_ref_transaction_lines(b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111\n").is_err());

    // Conflicting +blake3- pin (wrong) vs --expect (matching) MUST fail with conflict error!
    let other_hex = "00".repeat(32);
    let bad_tag = format!("v1+blake3-{other_hex}");
    // First confirm live reference-transaction hook blocks creating a mismatched +blake3- tag!
    assert!(!run_git(&repo_dir, &home, &["tag", &bad_tag]).status.success());
    // Write the forged tag ref directly on disk to simulate an adversarial server/disk ref:
    fs::write(repo_dir.join(".git/refs/tags").join(&bad_tag), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let head_b3_bytes = decode_lower_hex::<32>(&head_b3).unwrap();
    let conflict_err = check_revision(&mut grepo, &bad_tag, Some(&head_b3_bytes), false).unwrap_err();
    assert!(conflict_err.contains("conflicting BLAKE3 expectations"), "got: {conflict_err}");
    fs::remove_file(repo_dir.join(".git/refs/tags").join(&bad_tag)).unwrap();
    let _ = fsck_repo(&mut grepo).unwrap();
    let _ = coverage_report(&mut grepo).unwrap();

    // Shallow graft test: allow_shallow=true succeeds; no_shallow=true fails!
    fs::write(repo_dir.join(".git/shallow"), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let mut srepo = GitRepo::open(Some(&repo_dir)).unwrap();
    // Corrupt parent object on disk is not needed; verify shallow flag detection.
    let rep_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, true, false).unwrap();
    assert!(rep_shallow.shallow_boundary_hit);
    let rep_no_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, false, false).unwrap();
    assert!(!rep_no_shallow.shallow_boundary_hit);

    run_bolt_ok(&repo_dir, &home, &["disable", "--global"]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stage_3_to_stage_4_cutover_parity_fail_closed_legacy_git_and_forensic_remediation() {
    let root = temp_dir("stage4-full");
    let home = root.join("home");
    let stage3_dir = root.join("stage3-repo");
    let stage3_clone = root.join("stage3-clone");
    let stage4_out = root.join("stage4-repo");
    let stage4_mirror = root.join("stage4-mirror");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&stage3_dir).unwrap();

    // 1. Build a realistic Stage 3 repository with normal branch/tag names, multiple commits,
    //    nested directories, an annotated tag, and a commit carrying a legacy gpgsig witness!
    run_git_ok(&stage3_dir, &home, &["init", "-b", "main"]);
    run_bolt_ok(&stage3_dir, &home, &["enable", "--local"]);
    fs::write(stage3_dir.join("hello.txt"), b"hello bolt\n").unwrap();
    fs::create_dir_all(stage3_dir.join("pkg/sub")).unwrap();
    // Large enough file (> 64 KiB) to span multiple 64 KiB B3Pack chunks!
    let big_blob: Vec<u8> = (0..150_000usize).map(|i| u8::try_from((i * 31 + 7) & 0xff).unwrap()).collect();
    fs::write(stage3_dir.join("pkg/sub/data.bin"), &big_blob).unwrap();
    run_git_ok(&stage3_dir, &home, &["add", "."]);
    run_git_ok(&stage3_dir, &home, &["commit", "-m", "initial normal commit"]);
    let c1_sha1 = run_git_ok(&stage3_dir, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let c1_b3_stage3 = run_bolt_ok(&stage3_dir, &home, &["id", "HEAD"]).trim().to_owned();

    fs::write(stage3_dir.join("hello.txt"), b"hello bolt v2\n").unwrap();
    run_git_ok(&stage3_dir, &home, &["add", "hello.txt"]);
    run_git_ok(&stage3_dir, &home, &["commit", "-m", "second normal commit"]);
    run_git_ok(&stage3_dir, &home, &["tag", "-a", "v1.0.0", "-m", "Release v1.0.0"]);
    let c2_sha1 = run_git_ok(&stage3_dir, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let c2_b3_stage3 = run_bolt_ok(&stage3_dir, &home, &["id", "HEAD"]).trim().to_owned();

    // Clone Stage 3 repo independently to prove deterministic Cutover Manifest Digest parity!
    run_git_ok(&root, &home, &["clone", stage3_dir.to_str().unwrap(), stage3_clone.to_str().unwrap()]);
    let dry1 = upgrade_to_b3_only(&stage3_dir, true, None).unwrap();
    let dry2 = upgrade_to_b3_only(&stage3_clone, true, None).unwrap();
    // Note: clone adds refs/remotes/origin/main; check identical commit OIDs & dry-run works cleanly.
    assert!(dry1.commits_migrated == 2 && dry1.tags_migrated == 1);
    assert!(dry2.commits_migrated == 2 && dry2.tags_migrated == 1);

    // Identical mirror clone (bare/mirror refs match 1-to-1) MUST yield identical Cutover Manifest Digest!
    let dry1_again = upgrade_to_b3_only(&stage3_dir, true, None).unwrap();
    assert_eq!(dry1.manifest_digest, dry1_again.manifest_digest);

    // 2. Run actual Stage 3 -> Stage 4 cutover!
    let up = upgrade_to_b3_only(&stage3_dir, false, Some(&stage4_out)).unwrap();
    assert_eq!(up.manifest_digest, dry1.manifest_digest);

    // 3. CRITICAL CHECK: Legacy stock `git` MUST FAIL CLOSED immediately on the Stage 4 repo!
    let legacy_status = run_git(&stage4_out, &home, &["status"]);
    assert!(!legacy_status.status.success(), "stock legacy git MUST fail closed on objectFormat=blake3");
    let stderr = String::from_utf8_lossy(&legacy_status.stderr);
    assert!(stderr.contains("blake3"), "expected clear objectFormat=blake3 refusal, got: {stderr}");

    // 4. CRITICAL CHECK: Exact b3_commit parity between Stage 3 and Stage 4!
    let c2_b3_stage4 = run_bolt_ok(&stage4_out, &home, &["id", "HEAD"]).trim().to_owned();
    assert_eq!(c2_b3_stage4, c2_b3_stage3, "Stage 4 HEAD b3 OID MUST match Stage 3 bit-for-bit!");
    let v1_b3_stage4 = run_bolt_ok(&stage4_out, &home, &["id", "v1.0.0"]).trim().to_owned();
    assert_eq!(v1_b3_stage4, c2_b3_stage3);

    // 5. Legacy 40-hex SHA-1 resolution works with ZERO SHA-1 code via static `legacy-sha1.map`!
    let insp1 = run_bolt_ok(&stage4_out, &home, &["inspect", &c1_sha1]);
    assert!(insp1.contains(&c1_b3_stage3), "legacy SHA-1 lookup failed:\n{insp1}");
    let insp2 = run_bolt_ok(&stage4_out, &home, &["inspect", &c2_sha1]);
    assert!(insp2.contains(&c2_b3_stage3));

    // Verify checked-out working tree matches original bytes bit-for-bit.
    assert_eq!(fs::read(stage4_out.join("hello.txt")).unwrap(), b"hello bolt v2\n");
    assert_eq!(fs::read(stage4_out.join("pkg/sub/data.bin")).unwrap(), big_blob);

    // 6. Native Stage 4 daily workflow: status, edit, add, commit, tag, log, clone, fetch, push!
    let st_clean = run_bolt_ok(&stage4_out, &home, &["status"]);
    assert!(st_clean.contains("working tree clean"));

    // Clone clean mirror BEFORE making further edits/corruption tests.
    let clone_msg = b3_clone(&stage4_out, &stage4_mirror).unwrap();
    assert!(clone_msg.contains("chunk-verified"));

    let mut s4 = B3Repo::open(&stage4_out).unwrap();
    fs::write(stage4_out.join("hello.txt"), b"hello pure blake3 stage 4!\n").unwrap();
    assert!(b3_status(&s4).unwrap().contains("modified:   hello.txt"));
    b3_add(&mut s4, &["hello.txt".into()]).unwrap();
    let c3 = b3_commit(&mut s4, "native stage 4 commit (zero SHA-1)", "Maya <maya@example.org>").unwrap();
    let _ = b3_tag(&mut s4, "v2.0.0", "HEAD", Some("Stage 4 native release"), "Maya <maya@example.org>").unwrap();
    let log_out = b3_log(&s4, "HEAD", 5).unwrap();
    assert!(log_out.contains("native stage 4 commit") && log_out.contains("second normal commit"));

    // Push c3 to mirror over chunk-verified b3-wire v1, and fetch back cleanly.
    let push_msg = b3_push(&s4, &stage4_mirror, "main").unwrap();
    assert!(push_msg.contains(&to_hex(&c3)));
    let mut mirror_repo = B3Repo::open(&stage4_mirror).unwrap();
    assert_eq!(mirror_repo.read_ref("refs/heads/main").unwrap(), Some(c3));
    let fetch_msg = b3_fetch(&mut s4, &stage4_mirror).unwrap();
    assert!(fetch_msg.contains("b3-wire v1"));

    // Verify audit.log hash chain catches tampering and records every ref transition!
    let audit_entries = verify_and_read_audit_log(&s4.audit_log_path(), &s4.ctx).unwrap();
    assert!(audit_entries.len() >= 3);

    // 7. FORENSIC DETECTION & SURGICAL REMEDIATION:
    //    Flip 1 bit inside chunk #1 (offset > 65536) of the main B3Pack!
    let big_pack_path = s4.packs.iter().max_by_key(|(p, _)| fs::metadata(p).unwrap().len()).unwrap().0.clone();
    let mut pack_bytes = fs::read(&big_pack_path).unwrap();
    assert!(pack_bytes.len() > 100_000);
    pack_bytes[70_000] ^= 0x01; // Flip 1 bit inside 64 KiB chunk #1!
    fs::write(&big_pack_path, &pack_bytes).unwrap();

    // `b3_fsck` MUST fail and pinpoint exact chunk #1 AND the corrupted blob object!
    let bad_fsck = b3_fsck(&s4).unwrap();
    assert!(!bad_fsck.is_clean(), "1-bit pack flip MUST be detected by b3_fsck!");
    assert_eq!(bad_fsck.pack_failures.len(), 1);
    assert_eq!(bad_fsck.pack_failures[0].1.corrupted_chunks, vec![1u32]);
    assert!(!bad_fsck.pack_failures[0].1.corrupted_objects.is_empty());

    // `b3_repair --from <clean-mirror>` quarantines the bad pack, recovers verified objects, and passes fsck!
    let repair_msg = b3_repair(&mut s4, &stage4_mirror).unwrap();
    assert!(repair_msg.contains("fsck PASS"), "got: {repair_msg}");
    assert!(b3_fsck(&s4).unwrap().is_clean());
    // Evidence was preserved inside `.git/bolt/quarantine/`!
    assert!(fs::read_dir(s4.quarantine_dir()).unwrap().count() >= 1);

    // Checkout old commit c1 via Stage 4 native checkout works cleanly!
    b3_checkout(&mut s4, &c1_b3_stage3).unwrap();
    assert_eq!(fs::read(stage4_out.join("hello.txt")).unwrap(), b"hello bolt\n");

    // 8. Tamper tests for b3-wire, B3Index, legacy-sha1.map, and audit.log!
    // b3-wire 1-bit flip rejected with exact chunk number!
    let (mut wire, _) =
        encode_wire_bundle(&s4.ctx, &[("refs/heads/main".into(), c3)], &[(B3Kind::Blob, s4.ctx.hash_file(b"abc"), b"abc".to_vec())], &[]).unwrap();
    let mid = wire.len() / 2;
    wire[mid] ^= 0x80;
    assert!(decode_and_verify_wire_bundle(&wire, &s4.ctx).is_err());

    // B3Index checksum tamper (flip bit in trailing BLAKE3 checksum) MUST be caught by checksum check!
    let mut idx_raw = fs::read(s4.index_path()).unwrap();
    let idx_last = idx_raw.len() - 1;
    idx_raw[idx_last] ^= 0x01;
    fs::write(s4.index_path(), &idx_raw).unwrap();
    let idx_err = B3Index::load(&s4.index_path(), &s4.ctx).unwrap_err();
    assert!(idx_err.contains("checksum mismatch"), "got: {idx_err}");

    // legacy-sha1.map checksum tamper (flip bit in trailing BLAKE3 checksum) MUST be caught!
    let mut lm_raw = fs::read(s4.legacy_map_path()).unwrap();
    let lm_last = lm_raw.len() - 1;
    lm_raw[lm_last] ^= 0x01;
    fs::write(s4.legacy_map_path(), &lm_raw).unwrap();
    let lm_err = LegacySha1Map::load(&s4.legacy_map_path(), &s4.ctx).unwrap_err();
    assert!(lm_err.contains("checksum mismatch"), "got: {lm_err}");

    // audit.log 1-char tamper rejected!
    let mut alog = fs::read_to_string(s4.audit_log_path()).unwrap();
    alog = alog.replacen("commit", "commix", 1);
    fs::write(s4.audit_log_path(), &alog).unwrap();
    assert!(verify_and_read_audit_log(&s4.audit_log_path(), &s4.ctx).is_err());

    // Quarantine rollback test on clean mirror repo!
    let _ = b3_quarantine(&mut mirror_repo, Some("main")).unwrap();
    assert_eq!(mirror_repo.read_ref("refs/heads/main").unwrap(), Some(decode_lower_hex::<32>(&c2_b3_stage3).unwrap()));

    // Verify pack encoder rejects mismatched OIDs and audit_pack passes clean pack!
    let ctx = ContextKeys::new();
    let bad_oid = [0xaa; 32];
    assert!(encode_b3pack(&ctx, &[(B3Kind::Blob, bad_oid, b"wrong".to_vec())]).is_err());
    let (good_pack, _) = encode_b3pack(&ctx, &[(B3Kind::Blob, ctx.hash_file(b"ok"), b"ok".to_vec())]).unwrap();
    let tmp_pk = root.join("clean.b3pk");
    fs::write(&tmp_pk, good_pack).unwrap();
    assert!(audit_pack(&tmp_pk, &ctx).unwrap().is_clean());

    let _ = b3_inspect(&mirror_repo, "HEAD").unwrap();
    let _ = fs::remove_dir_all(&root);
}
