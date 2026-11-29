#!/usr/bin/env python3
"""Planted-fault self-tests for tools/causal_check.py (SSF Manual Chapter 2).

Proves causal_check.py itself:
  1. ACCEPTS a genuine runtime RED -> GREEN fix under --mode fix.
  2. REJECTS a vacuous fix whose new test already passes on BASE under --mode fix.
  3. REJECTS a compile-only failure misclassified under --mode fix (and accepts it under --mode api).
  4. REJECTS a broken fix whose test stays RED on HEAD.
  5. REJECTS a fix commit whose test is #[ignore]d (0 tests executed).
  6. ACCEPTS a pure refactor commit under --mode refactor.
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAUSAL = os.path.join(ROOT, "tools", "causal_check.py")


def git(cwd, *args):
    env = os.environ.copy()
    env.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "t@e",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "t@e",
        }
    )
    r = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {args} failed: {r.stderr}")
    return r.stdout.strip()


def run_causal(repo, base, head, mode, target_dir):
    return subprocess.run(
        [sys.executable, CAUSAL, "--repo", repo, "--base", base, "--head", head, "--mode", mode, "--target-dir", target_dir],
        capture_output=True,
        text=True,
    )


def make_base_crate(repo):
    os.makedirs(os.path.join(repo, "src"))
    os.makedirs(os.path.join(repo, "tests"))
    with open(os.path.join(repo, "Cargo.toml"), "w") as f:
        f.write('[package]\nname = "mini"\nversion = "0.1.0"\nedition = "2024"\n')
    with open(os.path.join(repo, "src", "lib.rs"), "w") as f:
        f.write("pub fn is_valid_len(n: usize) -> bool {\n    n <= 64\n}\n")
    with open(os.path.join(repo, "tests", "basic.rs"), "w") as f:
        f.write("#[test]\nfn base_ok() {\n    assert!(mini::is_valid_len(10));\n}\n")
    # Generate Cargo.lock so --locked works cleanly
    r = subprocess.run(["cargo", "generate-lockfile"], cwd=repo, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"cargo generate-lockfile failed: {r.stderr}")
    git(repo, "init", "-b", "main", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    return git(repo, "rev-parse", "HEAD")


def check(cond, msg):
    if not cond:
        raise RuntimeError(f"FAIL: {msg}")


def main():
    tmp = tempfile.mkdtemp(prefix="causal-selftest-")
    try:
        repo = os.path.join(tmp, "repo")
        target = os.path.join(tmp, "target")
        os.makedirs(repo)
        base = make_base_crate(repo)

        # 1. Genuine RED -> GREEN fix (reject n == 0!)
        git(repo, "checkout", "-q", "-b", "case1", base)
        with open(os.path.join(repo, "src", "lib.rs"), "w") as f:
            f.write("pub fn is_valid_len(n: usize) -> bool {\n    n > 0 && n <= 64\n}\n")
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\nfn rejects_zero_len() {\n    assert!(!mini::is_valid_len(0));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "fix zero len")
        r = run_causal(repo, base, "HEAD", "fix", target)
        check(r.returncode == 0 and "base=RUNTIME_FAIL head=PASSED" in r.stdout, f"case1 should PASS: {r.stdout}\n{r.stderr}")
        print("  PASS (1/7): genuine RED -> GREEN fix accepted")

        # 2. Vacuous test (already passes on BASE!)
        git(repo, "checkout", "-q", "-b", "case2", base)
        with open(os.path.join(repo, "src", "lib.rs"), "w") as f:
            f.write("pub fn is_valid_len(n: usize) -> bool {\n    n > 0 && n <= 64\n}\n")
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\nfn vacuous_middle_val() {\n    assert!(mini::is_valid_len(32));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "vacuous test")
        r = run_causal(repo, base, "HEAD", "fix", target)
        check(r.returncode != 0 and "ALREADY PASSED" in r.stdout, f"case2 should FAIL as vacuous: {r.stdout}\n{r.stderr}")
        print("  PASS (2/7): vacuous already-green test rejected")

        # 3. Compile-only failure misclassified under --mode fix, accepted under --mode api
        git(repo, "checkout", "-q", "-b", "case3", base)
        with open(os.path.join(repo, "src", "lib.rs"), "a") as f:
            f.write("\npub fn brand_new_api(n: usize) -> bool { n == 42 }\n")
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\nfn test_new_api() {\n    assert!(mini::brand_new_api(42));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "new api")
        r_fix = run_causal(repo, base, "HEAD", "fix", target)
        check(r_fix.returncode != 0 and "COMPILE_ERROR" in r_fix.stdout, f"case3 under fix should FAIL: {r_fix.stdout}")
        r_api = run_causal(repo, base, "HEAD", "api", target)
        check(r_api.returncode == 0 and "base=COMPILE_ERROR head=PASSED" in r_api.stdout, f"case3 under api should PASS: {r_api.stdout}")
        print("  PASS (3/7): compile-only failure rejected in --mode fix and accepted in --mode api")

        # 4. Broken fix that stays RED on HEAD
        git(repo, "checkout", "-q", "-b", "case4", base)
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\nfn broken_still_red() {\n    assert!(!mini::is_valid_len(0));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "forgot the fix")
        r = run_causal(repo, base, "HEAD", "fix", target)
        check(r.returncode != 0 and "head=RUNTIME_FAIL" in r.stdout, f"case4 should FAIL on HEAD: {r.stdout}")
        print("  PASS (4/7): broken fix staying RED on HEAD rejected")

        # 5. Ignored test (0 tests run!)
        git(repo, "checkout", "-q", "-b", "case5", base)
        with open(os.path.join(repo, "src", "lib.rs"), "w") as f:
            f.write("pub fn is_valid_len(n: usize) -> bool {\n    n > 0 && n <= 64\n}\n")
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\n#[ignore]\nfn ignored_witness() {\n    assert!(!mini::is_valid_len(0));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "ignored test")
        r = run_causal(repo, base, "HEAD", "fix", target)
        check(r.returncode != 0, f"case5 ignored test should FAIL: {r.stdout}")
        print("  PASS (5/7): #[ignore]d zero-executed witness rejected")

        # 6. Pure refactor with no test diff under --mode refactor
        git(repo, "checkout", "-q", "-b", "case6", base)
        with open(os.path.join(repo, "src", "lib.rs"), "w") as f:
            f.write("pub fn is_valid_len(n: usize) -> bool {\n    const MAX: usize = 64;\n    n <= MAX\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "refactor constant\n\nCausal-Mode: refactor")
        r = run_causal(repo, base, "HEAD", "refactor", target)
        check(r.returncode == 0, f"case6 refactor should PASS: {r.stdout}")
        print("  PASS (6/7): pure refactor commit accepted under --mode refactor")

        # 7. M10: 0-test infrastructure failure on BASE (unparseable Cargo.lock under --locked)
        # MUST be rejected as INFRA_ERROR, NEVER accepted as a semantic RUNTIME_FAIL witness!
        git(repo, "checkout", "-q", "-b", "case7_base", base)
        with open(os.path.join(repo, "Cargo.lock"), "w") as f:
            f.write("not valid toml === [\n")
        git(repo, "add", "Cargo.lock")
        git(repo, "commit", "-q", "-m", "corrupt lockfile on base")
        bad_base = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", "-q", base, "--", "Cargo.lock")
        with open(os.path.join(repo, "tests", "basic.rs"), "a") as f:
            f.write("\n#[test]\nfn vacuous_under_broken_lock() {\n    assert!(mini::is_valid_len(10));\n}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "fix lockfile + add vacuous test")
        r = run_causal(repo, bad_base, "HEAD", "fix", target)
        check(r.returncode != 0 and "INFRA_ERROR" in r.stdout, f"case7 infra failure on BASE must FAIL as INFRA_ERROR: {r.stdout}\n{r.stderr}")
        print("  PASS (7/7): 0-test BASE infrastructure error rejected as INFRA_ERROR (M10)")

        print("PASS: all 7/7 causal_check self-tests passed.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
