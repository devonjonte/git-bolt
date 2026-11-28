include!("../tools/require_nextest.rs");

use git_bolt::canonical::{
    CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, build_canonical_commit, build_canonical_tag, encode_canonical_tree,
};
use git_bolt::git::{GitRepo, ObjKind, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use git_bolt::overlay::{
    RefTarget, RefUpdate, add_blake3_headers_to_commit, check_revision, coverage_report, fsck_repo, parse_commit, parse_ref_transaction_lines,
    verify_commit_chain, verify_ref_batch,
};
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
fn canonical_tree_commit_and_tag_encoding_and_strict_rejections() {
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
    assert!(!raw_tree.is_empty());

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

    // CanonicalTag encoding.
    let commit_b3 = ctx.hash_commit(&c1);
    let raw_tag = b"object 3333333333333333333333333333333333333333\ntype commit\ntag v1.0.0\ntagger A <a@b> 2 +0000\n\nrelease\n";
    let ctag = build_canonical_tag(&commit_b3, raw_tag).unwrap();
    assert!(ctag.starts_with(format!("object {}\n", to_hex(&commit_b3)).as_bytes()));

    // Optional +blake3-<64> parser rejects malformed/conflicting/walk-op pins.
    let pin_hex = to_hex(&commit_b3);
    assert_eq!(extract_blake3_pin_from_refname(&format!("refs/tags/v1.0.0+blake3-{pin_hex}")).unwrap(), Some(commit_b3));
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{}", &pin_hex[..48])).is_err());
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{pin_hex}~1")).is_err());
    let _ = fs::remove_dir_all(temp_dir("canon-noop"));
}

#[test]
fn overlay_hooks_policy_and_tamper_detection() {
    let root = temp_dir("overlay");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Enable global hooks without touching core.hooksPath.
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_bolt_ok(&repo_dir, &home, &["enable", "--global"]);
    assert!(!run_git(&repo_dir, &home, &["config", "--global", "--get", "core.hooksPath"]).status.success());

    // Normal workflow: plain git commits automatically gain bolt-tree & bolt-parent headers.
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

    // Stock `git fsck --strict` and `git bolt fsck` both pass cleanly.
    run_git_ok(&repo_dir, &home, &["fsck", "--strict"]);
    let fsck_out = run_bolt_ok(&repo_dir, &home, &["fsck"]);
    assert!(fsck_out.contains("verified cleanly"));

    // Coverage and check with ordinary branch names.
    let cov = run_bolt_ok(&repo_dir, &home, &["coverage"]);
    assert!(cov.contains("1/1 ref tips carry BLAKE3 headers"));
    let head_b3 = run_bolt_ok(&repo_dir, &home, &["id", "HEAD"]).trim().to_owned();
    let chk = run_bolt_ok(&repo_dir, &home, &["check", "HEAD", "--expect", &head_b3]);
    assert!(chk.contains("OK HEAD"));

    // Commit with pre-existing gpgsig is preserved untouched.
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

    // `bolt.missing = error` rejects a plain commit arriving on a remote-tracking ref.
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

    // Tampered bolt-tree digest is caught.
    let tpos = raw2.find("bolt-tree blake3 ").unwrap() + 58;
    let mut bad_tree_raw = raw2.clone();
    let trepl = if &bad_tree_raw[tpos..tpos + 4] == "dead" { "beef" } else { "dead" };
    bad_tree_raw.replace_range(tpos..tpos + 4, trepl);
    let bad_tree_oid = grepo.hash_object_write(ObjKind::Commit, bad_tree_raw.as_bytes()).unwrap();
    let ctx = ContextKeys::new();
    let err_tree = verify_commit_chain(&mut grepo, &ctx, &bad_tree_oid, None, true, false).unwrap_err();
    assert!(err_tree.message.contains("bolt-tree mismatch"), "got: {}", err_tree.message);

    // Tampered bolt-parent digest is caught.
    let ppos = raw2.find("bolt-parent blake3 ").unwrap() + 19;
    let mut bad_p = raw2.clone();
    let repl = if &bad_p[ppos..ppos + 4] == "beef" { "cafe" } else { "beef" };
    bad_p.replace_range(ppos..ppos + 4, repl);
    let bad_p_oid = grepo.hash_object_write(ObjKind::Commit, bad_p.as_bytes()).unwrap();
    let err_parent = verify_commit_chain(&mut grepo, &ctx, &bad_p_oid, None, true, false).unwrap_err();
    assert!(err_parent.message.contains("bolt-parent #0 mismatch"), "got: {}", err_parent.message);

    // Malformed reference-transaction record is rejected.
    assert!(parse_ref_transaction_lines(b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111\n").is_err());

    // Conflicting +blake3- pin (wrong) vs --expect (matching) fails with a conflict error.
    let other_hex = "00".repeat(32);
    let bad_tag = format!("v1+blake3-{other_hex}");
    assert!(!run_git(&repo_dir, &home, &["tag", &bad_tag]).status.success());
    fs::write(repo_dir.join(".git/refs/tags").join(&bad_tag), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let head_b3_bytes = decode_lower_hex::<32>(&head_b3).unwrap();
    let conflict_err = check_revision(&mut grepo, &bad_tag, Some(&head_b3_bytes), false).unwrap_err();
    assert!(conflict_err.contains("conflicting BLAKE3 expectations"), "got: {conflict_err}");
    fs::remove_file(repo_dir.join(".git/refs/tags").join(&bad_tag)).unwrap();
    let _ = fsck_repo(&mut grepo).unwrap();
    let _ = coverage_report(&mut grepo).unwrap();

    // Shallow graft handling: allow_shallow=true stops at graft; allow_shallow=false walks past.
    fs::write(repo_dir.join(".git/shallow"), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let mut srepo = GitRepo::open(Some(&repo_dir)).unwrap();
    let rep_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, true, false).unwrap();
    assert!(rep_shallow.shallow_boundary_hit);
    let rep_no_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, false, false).unwrap();
    assert!(!rep_no_shallow.shallow_boundary_hit);

    run_bolt_ok(&repo_dir, &home, &["disable", "--global"]);
    let _ = fs::remove_dir_all(&root);
}
