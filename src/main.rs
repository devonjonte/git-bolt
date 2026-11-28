use git_bolt::b3_store::audit::verify_and_read_audit_log;
use git_bolt::b3_store::ops::{
    b3_add, b3_checkout, b3_clone, b3_commit, b3_fetch, b3_fsck, b3_inspect, b3_log, b3_peel_to_commit, b3_push, b3_quarantine, b3_repair, b3_status, b3_tag,
};
use git_bolt::b3_store::{B3Repo, find_b3_repo_root};
use git_bolt::canonical::ContextKeys;
use git_bolt::git::GitRepo;
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::overlay::{
    DigestCache, check_revision, compute_commit_digest, coverage_report, disable_bolt, enable_bolt, fsck_repo, peel_to_commit, run_post_commit_hook,
    run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy,
};
use git_bolt::upgrade::upgrade_to_b3_only;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt (bolt) — frictionless BLAKE3 protection, forensics, and pure-BLAKE3 acceleration for Git (pre-1.0)

STAGES 1-3 (Stock Git overlay — keep typing plain `git`, zero workflow changes):
  git bolt enable [--global | --local]           Stage 1: invisible BLAKE3 headers & verification
  git bolt disable [--global | --local]          remove git-bolt hooks
  git bolt coverage                              Stage 2: report BLAKE3 adoption coverage across refs
  git bolt policy --missing ignore|warn|error [--global | --local]   Stage 2/3: set policy
  git bolt id [<rev>]                            print a commit's canonical 64-hex BLAKE3 ID
  git bolt check [<rev>] [--expect <64-hex>] [--no-shallow]
  git bolt fsck                                  verify BLAKE3 integrity (works in Stages 1-4!)

STAGE 3 -> STAGE 4 CUTOVER:
  git bolt upgrade --b3-only [--dry-run] [--out <dir>]   deterministic one-way cutover to b3-only mode

STAGE 4 (`b3-only` mode — zero SHA-1, native BLAKE3 engine):
  bolt init [<dir>]                              create a new Stage 4 b3-only repository
  bolt status                                    fast pure-BLAKE3 working-tree status
  bolt add <path>...                             stage files into B3Index & B3Pack
  bolt commit -m <msg> [--author <name>]         create a native CanonicalCommit
  bolt tag <name> [<rev>] [-m <msg>]             create a lightweight or annotated tag
  bolt log [<rev>] [-n <count>]                  walk pure-BLAKE3 commit history
  bolt checkout <rev>                            check out a verified b3 commit
  bolt clone <src-dir> <dst-dir>                 clone over chunk-verified b3-wire v1
  bolt fetch <remote-dir>                        fetch over chunk-verified b3-wire v1
  bolt push <remote-dir> <ref>                   push over chunk-verified b3-wire v1
  bolt inspect <rev|b3|legacy-sha1>              forensic object lookup (supports legacy-sha1.map)
  bolt audit-log                                 verify and display hash-chained ref audit log
  bolt quarantine [--rollback <ref>]             isolate corrupted packs & optionally roll back ref
  bolt repair --from <mirror-dir>                surgically recover corrupted/missing objects from mirror
  bolt version
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let first = args[0].as_str();
    let res: Result<i32, String> = match first {
        "__hook-post-commit" => run_post_commit_hook().map(|()| 0),
        "__hook-post-merge" => run_post_merge_hook().map(|()| 0),
        "__hook-post-rewrite" => run_post_rewrite_hook().map(|()| 0),
        "__hook-reference-transaction" => {
            let phase = args.get(1).map(|s| s.as_str()).unwrap_or("");
            run_reference_transaction_hook(phase).map(|()| 0)
        }
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(),
        "id" => cmd_id(&args[1..]),
        "check" | "verify" => cmd_check(&args[1..]),
        "fsck" => cmd_fsck(),
        "upgrade" => cmd_upgrade(&args[1..]),
        "init" => cmd_b3_init(&args[1..]),
        "status" => cmd_b3_status(),
        "add" => cmd_b3_add(&args[1..]),
        "commit" => cmd_b3_commit(&args[1..]),
        "tag" => cmd_b3_tag(&args[1..]),
        "log" => cmd_b3_log(&args[1..]),
        "checkout" => cmd_b3_checkout(&args[1..]),
        "clone" => cmd_b3_clone(&args[1..]),
        "fetch" => cmd_b3_fetch(&args[1..]),
        "push" => cmd_b3_push(&args[1..]),
        "inspect" => cmd_b3_inspect(&args[1..]),
        "audit-log" => cmd_b3_audit_log(),
        "quarantine" => cmd_b3_quarantine(&args[1..]),
        "repair" => cmd_b3_repair(&args[1..]),
        "-V" | "--version" | "version" => {
            println!("git-bolt {} (pre-1.0 experimental)", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        other => Err(format!("unknown subcommand {other:?}\n\n{USAGE}")),
    };

    match res {
        Ok(0) => ExitCode::SUCCESS,
        Ok(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        Err(msg) => {
            eprintln!("git-bolt: error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn cwd() -> Result<PathBuf, String> {
    env::current_dir().map_err(|e| format!("current_dir: {e}"))
}

fn cmd_enable_disable(args: &[String], enable: bool) -> Result<i32, String> {
    let (mut global, mut local) = (false, false);
    for a in args {
        match a.as_str() {
            "--global" => global = true,
            "--local" => local = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if global && local {
        return Err("cannot pass both --global and --local".into());
    }
    if !global && !local {
        global = true;
    }
    if enable {
        enable_bolt(global)?;
        let scope = if global { "global" } else { "repository" };
        println!("Enabled git-bolt ({scope} native Git hooks `hook.bolt-*`; `core.hooksPath` untouched).");
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({}).", if global { "global" } else { "local" });
    }
    Ok(0)
}

fn cmd_policy(args: &[String]) -> Result<i32, String> {
    let mut missing: Option<String> = None;
    let (mut global, mut local) = (false, false);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--missing" => {
                i += 1;
                missing = Some(args.get(i).ok_or("--missing requires ignore, warn, or error")?.clone());
            }
            "--global" => global = true,
            "--local" => local = true,
            other => return Err(format!("unknown option for policy: {other}")),
        }
        i += 1;
    }
    if global && local {
        return Err("cannot pass both --global and --local".into());
    }
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, &pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(0)
}

fn cmd_coverage() -> Result<i32, String> {
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report(&mut repo)?);
    Ok(0)
}

fn cmd_id(args: &[String]) -> Result<i32, String> {
    if args.len() > 1 {
        return Err("usage: git bolt id [<rev>]".into());
    }
    let rev = args.first().map(|s| s.as_str()).unwrap_or("HEAD");
    if let Some(root) = find_b3_repo_root(&cwd()?) {
        let repo = B3Repo::open(&root)?;
        let oid = repo.resolve_rev(rev)?;
        let commit = b3_peel_to_commit(&repo, &oid)?;
        println!("{}", to_hex(&commit));
        return Ok(0);
    }
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse(rev)?;
    let commit_oid = peel_to_commit(&mut repo, &oid).map_err(|e| e.message)?;
    let ctx = ContextKeys::new();
    let mut cache = DigestCache::memory_only();
    let dig = compute_commit_digest(&mut repo, &ctx, &commit_oid, &mut cache).map_err(|e| e.message)?;
    println!("{}", to_hex(&dig));
    Ok(0)
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut expected: Option<[u8; 32]> = None;
    let mut no_shallow = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--expect" => {
                i += 1;
                let h = args.get(i).ok_or("--expect requires 64-hex BLAKE3 digest")?;
                expected = Some(decode_lower_hex::<32>(h)?);
            }
            "--no-shallow" => no_shallow = true,
            a if a.starts_with('-') => return Err(format!("unknown option for check: {a}")),
            a => {
                if rev.is_some() {
                    return Err(format!("unexpected extra revision argument: {a}"));
                }
                rev = Some(a.to_owned());
            }
        }
        i += 1;
    }
    let target = rev.as_deref().unwrap_or("HEAD");
    if let Some(root) = find_b3_repo_root(&cwd()?) {
        let repo = B3Repo::open(&root)?;
        let oid = repo.resolve_rev(target)?;
        let commit = b3_peel_to_commit(&repo, &oid)?;
        if let Some(exp) = expected
            && commit != exp
        {
            return Err(format!("b3 commit mismatch: expected {}, got {}", to_hex(&exp), to_hex(&commit)));
        }
        let rep = b3_fsck(&repo)?;
        if !rep.is_clean() {
            return Err(rep.format_summary());
        }
        println!("OK {target}\n  blake3:  {}\n  mode:    Stage 4 b3-only (zero SHA-1)", to_hex(&commit));
        return Ok(0);
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", check_revision(&mut repo, target, expected.as_ref(), no_shallow)?);
    Ok(0)
}

fn cmd_fsck() -> Result<i32, String> {
    if let Some(root) = find_b3_repo_root(&cwd()?) {
        let repo = B3Repo::open(&root)?;
        let rep = b3_fsck(&repo)?;
        if rep.is_clean() {
            println!("{}", rep.format_summary());
            return Ok(0);
        }
        eprintln!("{}", rep.format_summary());
        return Ok(1);
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo(&mut repo)?);
    Ok(0)
}

fn cmd_upgrade(args: &[String]) -> Result<i32, String> {
    let mut b3_only = false;
    let mut dry_run = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--b3-only" => b3_only = true,
            "--dry-run" => dry_run = true,
            "--out" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out requires a directory path")?));
            }
            other => return Err(format!("unknown option for upgrade: {other}")),
        }
        i += 1;
    }
    if !b3_only {
        return Err("usage: git bolt upgrade --b3-only [--dry-run] [--out <dir>]".into());
    }
    let rep = upgrade_to_b3_only(&cwd()?, dry_run, out_dir.as_deref())?;
    println!("{}", rep.format_summary());
    Ok(0)
}

fn cmd_b3_init(args: &[String]) -> Result<i32, String> {
    if args.len() > 1 {
        return Err("usage: bolt init [<dir>]".into());
    }
    let dir = args.first().map(PathBuf::from).unwrap_or(cwd()?);
    let _ = B3Repo::init(&dir)?;
    println!("Initialized empty Stage 4 b3-only repository in {}", dir.display());
    Ok(0)
}

fn cmd_b3_status() -> Result<i32, String> {
    let repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_status(&repo)?);
    Ok(0)
}

fn cmd_b3_add(args: &[String]) -> Result<i32, String> {
    if args.is_empty() {
        return Err("usage: bolt add <path>...".into());
    }
    let mut repo = B3Repo::open(&cwd()?)?;
    let n = b3_add(&mut repo, args)?;
    println!("Staged {n} file(s) into B3Index.");
    Ok(0)
}

fn cmd_b3_commit(args: &[String]) -> Result<i32, String> {
    let mut message: Option<String> = None;
    let mut author = String::from("bolt user <user@localhost>");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--message" => {
                i += 1;
                message = Some(args.get(i).ok_or("-m requires a commit message")?.clone());
            }
            "--author" => {
                i += 1;
                author = args.get(i).ok_or("--author requires an identity string")?.clone();
            }
            other => return Err(format!("unknown option for commit: {other}")),
        }
        i += 1;
    }
    let msg = message.ok_or("usage: bolt commit -m <msg> [--author <name <email>>]")?;
    let mut repo = B3Repo::open(&cwd()?)?;
    let oid = b3_commit(&mut repo, &msg, &author)?;
    println!("Created b3 commit {}", to_hex(&oid));
    Ok(0)
}

fn cmd_b3_tag(args: &[String]) -> Result<i32, String> {
    let mut name: Option<String> = None;
    let mut target = String::from("HEAD");
    let mut message: Option<String> = None;
    let mut tagger = String::from("bolt user <user@localhost>");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--message" => {
                i += 1;
                message = Some(args.get(i).ok_or("-m requires a tag message")?.clone());
            }
            "--tagger" => {
                i += 1;
                tagger = args.get(i).ok_or("--tagger requires an identity string")?.clone();
            }
            a if a.starts_with('-') => return Err(format!("unknown option for tag: {a}")),
            a => {
                if name.is_none() {
                    name = Some(a.to_owned());
                } else {
                    target = a.to_owned();
                }
            }
        }
        i += 1;
    }
    let tname = name.ok_or("usage: bolt tag <name> [<rev>] [-m <msg>]")?;
    let mut repo = B3Repo::open(&cwd()?)?;
    let oid = b3_tag(&mut repo, &tname, &target, message.as_deref(), &tagger)?;
    println!("Tagged {tname} -> {}", to_hex(&oid));
    Ok(0)
}

fn cmd_b3_log(args: &[String]) -> Result<i32, String> {
    let mut rev = String::from("HEAD");
    let mut limit = 20usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--max-count" => {
                i += 1;
                let s = args.get(i).ok_or("-n requires an integer")?;
                limit = s.parse::<usize>().map_err(|_| format!("invalid count {s:?}"))?;
            }
            a if a.starts_with('-') => return Err(format!("unknown option for log: {a}")),
            a => rev = a.to_owned(),
        }
        i += 1;
    }
    let repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_log(&repo, &rev, limit)?);
    Ok(0)
}

fn cmd_b3_checkout(args: &[String]) -> Result<i32, String> {
    let [rev] = args else {
        return Err("usage: bolt checkout <rev>".into());
    };
    let mut repo = B3Repo::open(&cwd()?)?;
    let oid = b3_checkout(&mut repo, rev)?;
    println!("Checked out {}", to_hex(&oid));
    Ok(0)
}

fn cmd_b3_clone(args: &[String]) -> Result<i32, String> {
    let [src, dst] = args else {
        return Err("usage: bolt clone <src-dir> <dst-dir>".into());
    };
    println!("{}", b3_clone(Path::new(src), Path::new(dst))?);
    Ok(0)
}

fn cmd_b3_fetch(args: &[String]) -> Result<i32, String> {
    let [remote] = args else {
        return Err("usage: bolt fetch <remote-dir>".into());
    };
    let mut repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_fetch(&mut repo, Path::new(remote))?);
    Ok(0)
}

fn cmd_b3_push(args: &[String]) -> Result<i32, String> {
    let [remote, refname] = args else {
        return Err("usage: bolt push <remote-dir> <ref>".into());
    };
    let repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_push(&repo, Path::new(remote), refname)?);
    Ok(0)
}

fn cmd_b3_inspect(args: &[String]) -> Result<i32, String> {
    let [query] = args else {
        return Err("usage: bolt inspect <rev|b3|legacy-sha1>".into());
    };
    let repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_inspect(&repo, query)?);
    Ok(0)
}

fn cmd_b3_audit_log() -> Result<i32, String> {
    let repo = B3Repo::open(&cwd()?)?;
    let entries = verify_and_read_audit_log(&repo.audit_log_path(), &repo.ctx)?;
    for e in &entries {
        println!("{} {} {} -> {} ({})", e.timestamp, e.action, e.refname, to_hex(&e.new_b3), e.source);
    }
    println!("Verified {} hash-chained audit.log entry/entries cleanly.", entries.len());
    Ok(0)
}

fn cmd_b3_quarantine(args: &[String]) -> Result<i32, String> {
    let mut rollback: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--rollback" => {
                i += 1;
                rollback = Some(args.get(i).ok_or("--rollback requires a refname")?.clone());
            }
            other => return Err(format!("unknown option for quarantine: {other}")),
        }
        i += 1;
    }
    let mut repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_quarantine(&mut repo, rollback.as_deref())?);
    Ok(0)
}

fn cmd_b3_repair(args: &[String]) -> Result<i32, String> {
    let mut from: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                from = Some(PathBuf::from(args.get(i).ok_or("--from requires a mirror directory")?));
            }
            other => return Err(format!("unknown option for repair: {other}")),
        }
        i += 1;
    }
    let mirror = from.ok_or("usage: bolt repair --from <mirror-dir>")?;
    let mut repo = B3Repo::open(&cwd()?)?;
    println!("{}", b3_repair(&mut repo, &mirror)?);
    Ok(0)
}
