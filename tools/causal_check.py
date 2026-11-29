#!/usr/bin/env python3
"""Servil Software Factory Causal Testing — Half 1: Deterministic Red->Green Split Check.

Given a commit range BASE..HEAD, splits the diff mechanically into test changes vs.
shipped-code changes, applies ONLY test changes onto a clean detached worktree at BASE,
and verifies whether the affected tests produce a true semantic RED witness on BASE
before flipping GREEN on HEAD.

Modes (explicit via --mode or inferred from `Causal-Mode:` trailer in HEAD):
  fix       Strict runtime RED (or compile_fail doctest) on BASE + test_diff -> GREEN on HEAD.
            Compile errors on BASE are explicitly rejected as non-semantic kills.
  api       New public API: allows compile failure on BASE, warns that semantic verification
            must come from cross-family fault planting, and requires GREEN on HEAD.
  perf      Pure optimization: affected tests stay GREEN on BASE and HEAD.
  refactor  Pure cleanup/docs/tools: tests stay GREEN on HEAD (or compile_fail RED -> GREEN).

Usage:
    python3 tools/causal_check.py --base HEAD~1 --mode fix
    python3 tools/causal_check.py --base origin/main --json
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

TEST_FN_RE = re.compile(r"^\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
ATTR_TEST_RE = re.compile(r"^\s*#\[(?:[A-Za-z0-9_:]+::)?test(?:\s*\([^)]*\))?\]")
HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
TRAILER_RE = re.compile(r"^\s*Causal-Mode:\s*(fix|api|perf|refactor)\s*$", re.IGNORECASE | re.MULTILINE)


def run(cmd, cwd, env=None, check=True):
    e = os.environ.copy()
    if env:
        e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"Command failed ({r.returncode}): {cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r


def is_whole_test_file(path):
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    return norm.startswith("tests/") or norm.startswith("benches/") or "tests" in parts[:-1]


def find_cfg_test_ranges(text):
    """Return list of (start_line_1idx, end_line_1idx) covering #[cfg(test)] items and doc fences."""
    lines = text.splitlines()
    ranges = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(test)]"):
            start = i + 1
            j = i + 1
            depth = 0
            saw_open = False
            while j < n:
                ln = lines[j]
                opens = ln.count("{")
                closes = ln.count("}")
                if opens:
                    saw_open = True
                depth += opens - closes
                if (saw_open and depth <= 0) or (not saw_open and ln.strip().endswith(";")):
                    break
                j += 1
            ranges.append((start, min(j + 1, n)))
            i = j + 1
        elif stripped.startswith("///") and "```" in stripped:
            start = i + 1
            j = i + 1
            while j < n and lines[j].strip().startswith("///"):
                if "```" in lines[j]:
                    j += 1
                    break
                j += 1
            ranges.append((start, min(j, n)))
            i = j
        else:
            i += 1
    return ranges


def in_any_range(line_no, ranges):
    return any(lo <= line_no <= hi for lo, hi in ranges)


def find_enclosing_test_fn(text, changed_lines):
    """Given a file's text and 1-indexed changed line numbers, return sorted test fn names touched."""
    lines = text.splitlines()
    n = len(lines)
    fn_spans = []
    i = 0
    while i < n:
        if ATTR_TEST_RE.match(lines[i]):
            start = i + 1
            j = i + 1
            fn_name = None
            while j < n and j <= i + 6:
                m = TEST_FN_RE.match(lines[j])
                if m:
                    fn_name = m.group(1)
                    break
                j += 1
            if fn_name:
                depth = 0
                saw_open = False
                k = j
                while k < n:
                    opens = lines[k].count("{")
                    closes = lines[k].count("}")
                    if opens:
                        saw_open = True
                    depth += opens - closes
                    if saw_open and depth <= 0:
                        break
                    k += 1
                fn_spans.append((start, min(k + 1, n), fn_name))
                i = k + 1
                continue
        i += 1

    touched = set()
    for ln in changed_lines:
        for lo, hi, name in fn_spans:
            if lo <= ln <= hi:
                touched.add(name)
    return sorted(touched)


def git_show_file(repo, rev, path):
    r = run(["git", "show", f"{rev}:{path}"], repo, check=False)
    return r.stdout if r.returncode == 0 else None


def split_diff(repo, base, head):
    """Split BASE..HEAD into test patch, affected test function names, and doctest flag."""
    diff_files = run(["git", "diff", "--name-only", base, head], repo).stdout.splitlines()
    test_patches = []
    affected_tests = set()
    doctests_touched = False
    code_files_touched = []

    for path in diff_files:
        if not path.endswith(".rs"):
            continue
        file_diff = run(["git", "diff", "-U3", base, head, "--", path], repo).stdout
        if not file_diff.strip():
            continue
        head_text = git_show_file(repo, head, path) or ""

        if is_whole_test_file(path):
            test_patches.append(file_diff)
            changed_lines = extract_added_line_numbers(file_diff)
            for fn in find_enclosing_test_fn(head_text, changed_lines):
                affected_tests.add(fn)
            continue

        # Inside src/**, split hunks by whether they fall inside #[cfg(test)] or doc fences.
        test_ranges = find_cfg_test_ranges(head_text)
        header_lines, hunks = parse_file_diff(file_diff)
        kept_test_hunks = []
        saw_code_hunk = False
        for hunk_lines, new_start, new_count in hunks:
            end_line = new_start + max(new_count - 1, 0)
            if new_count > 0 and all(in_any_range(ln, test_ranges) for ln in range(new_start, end_line + 1)):
                kept_test_hunks.append(hunk_lines)
                changed = list(range(new_start, end_line + 1))
                for fn in find_enclosing_test_fn(head_text, changed):
                    affected_tests.add(fn)
                if any(l.startswith("+") and "///" in l for l in hunk_lines):
                    doctests_touched = True
            else:
                saw_code_hunk = True
        if kept_test_hunks:
            test_patches.append("\n".join(header_lines + [ln for h in kept_test_hunks for ln in h]) + "\n")
        if saw_code_hunk:
            code_files_touched.append(path)

    return "".join(test_patches), sorted(affected_tests), doctests_touched, code_files_touched


def parse_file_diff(file_diff):
    lines = file_diff.splitlines()
    header = []
    hunks = []
    cur = None
    cur_meta = None
    for ln in lines:
        m = HUNK_HDR_RE.match(ln)
        if m:
            if cur is not None:
                hunks.append((cur, cur_meta[0], cur_meta[1]))
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            cur = [ln]
            cur_meta = (new_start, new_count)
        elif cur is None:
            header.append(ln)
        else:
            cur.append(ln)
    if cur is not None:
        hunks.append((cur, cur_meta[0], cur_meta[1]))
    return header, hunks


def extract_added_line_numbers(file_diff):
    changed = []
    cur_new = 0
    for ln in file_diff.splitlines():
        m = HUNK_HDR_RE.match(ln)
        if m:
            cur_new = int(m.group(3))
            continue
        if ln.startswith("+++") or ln.startswith("---"):
            continue
        if ln.startswith("+"):
            changed.append(cur_new)
            cur_new += 1
        elif not ln.startswith("-"):
            cur_new += 1
    return changed


def run_targeted_tests(work_dir, test_names, run_doctests, target_dir):
    """Run targeted tests via cargo-nextest (and optional doctests), classifying the outcome."""
    env = {"CARGO_TARGET_DIR": target_dir}
    combined_out = []
    outcome = "PASSED"
    total_run = 0

    if test_names:
        expr = " | ".join(f"test(={name})" for name in test_names)
        r = run(["cargo", "nextest", "run", "--color", "never", "--locked", "--no-fail-fast", "-E", expr], work_dir, env=env, check=False)
        txt = r.stdout + "\n" + r.stderr
        combined_out.append(txt)
        m_sum = re.search(r"Summary \[[^\]]+\]\s+(\d+)\s+tests?\s+run:\s+(\d+)\s+passed(?:,\s+(\d+)\s+failed)?", txt)
        if m_sum:
            ran = int(m_sum.group(1))
            failed = int(m_sum.group(3) or "0")
            total_run += ran
            if ran == 0:
                return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
            if failed > 0:
                outcome = "RUNTIME_FAIL"
            elif r.returncode != 0:
                return "INFRA_ERROR", 0, "\n".join(combined_out)
        elif r.returncode != 0:
            if "error[E" in txt or "could not compile" in txt or "aborting due to" in txt:
                return "COMPILE_ERROR", 0, "\n".join(combined_out)
            if "0 tests run" in txt:
                return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
            # M10: A non-zero exit with no parsed test-failure summary (e.g. Cargo.lock
            # mismatch, missing tool, or runner crash before tests ran) is an INFRA_ERROR,
            # NEVER a semantic RUNTIME_FAIL witness.
            return "INFRA_ERROR", 0, "\n".join(combined_out)
        else:
            if "0 tests run" in txt:
                return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)

    if run_doctests and outcome == "PASSED":
        r = run(["cargo", "test", "--doc", "--locked"], work_dir, env=env, check=False)
        txt = r.stdout + "\n" + r.stderr
        combined_out.append(txt)
        m_doc = re.search(r"test result: (\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed", txt)
        if m_doc:
            total_run += int(m_doc.group(2)) + int(m_doc.group(3))
            if int(m_doc.group(3)) > 0:
                outcome = "RUNTIME_FAIL"
        elif r.returncode != 0:
            outcome = "COMPILE_ERROR"

    if total_run == 0 and not test_names and not run_doctests:
        return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)

    return outcome, total_run, "\n".join(combined_out)


def infer_mode(repo, base, head):
    # Inspect non-merge commits in base..head so GitHub's synthetic PR merge commit
    # at HEAD does not hide trailers, while a trailing refactor/perf commit cannot
    # weaken an earlier fix/api commit in the same PR (strictest mode wins).
    raw = run(["git", "log", "--no-merges", "--format=%B%x00", f"{base}..{head}"], repo).stdout
    commits = [c for c in raw.split("\x00") if c.strip()]
    if not commits:
        msg = run(["git", "log", "-1", "--format=%B", head], repo).stdout
        m = TRAILER_RE.search(msg)
        return m.group(1).lower() if m else "fix"
    rank = {"refactor": 0, "perf": 1, "api": 2, "fix": 3}
    best = "refactor"
    for c in commits:
        m = TRAILER_RE.search(c)
        mode = m.group(1).lower() if m else "fix"
        if rank[mode] > rank[best]:
            best = mode
    return best


def check_causal(repo, base, head, mode, target_dir):
    t0 = time.perf_counter()
    test_patch, test_names, doctests_touched, code_files = split_diff(repo, base, head)

    verdict = {
        "mode": mode,
        "base": base,
        "head": head,
        "affected_tests": test_names,
        "doctests_touched": doctests_touched,
        "code_files_touched": code_files,
        "base_outcome": None,
        "head_outcome": None,
        "ok": False,
        "reason": "",
        "elapsed_s": 0.0,
    }

    if not test_patch.strip() and not code_files:
        verdict["base_outcome"] = "SKIPPED"
        verdict["head_outcome"] = "SKIPPED"
        verdict["ok"] = True
        verdict["reason"] = "No Rust source or test changes in range (docs/manifests/tools-only commit)."
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    if mode in ("refactor", "perf") and not test_patch.strip():
        verdict["base_outcome"] = "SKIPPED_NO_TEST_DIFF"
        verdict["head_outcome"] = "SKIPPED_NO_TEST_DIFF"
        verdict["ok"] = True
        verdict["reason"] = f"{mode} commit with no test diff; existing suite covers invariants."
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    if not test_patch.strip() or (not test_names and not doctests_touched):
        verdict["base_outcome"] = "NO_TESTS_MATCHED"
        verdict["ok"] = False
        verdict["reason"] = f"mode={mode} requires at least one added/modified test or doctest as a causal witness."
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    tmp = tempfile.mkdtemp(prefix="git-bolt-causal-")
    wt_base = os.path.join(tmp, "wt-base")
    wt_head = os.path.join(tmp, "wt-head")
    try:
        run(["git", "worktree", "add", "--detach", "--quiet", wt_base, base], repo)
        patch_file = os.path.join(tmp, "test.patch")
        with open(patch_file, "w") as f:
            f.write(test_patch)
        ap = run(["git", "apply", "--check", patch_file], wt_base, check=False)
        if ap.returncode != 0:
            verdict["base_outcome"] = "PATCH_CONFLICT"
            verdict["reason"] = f"test_diff did not apply cleanly onto {base}: {ap.stderr.strip()}"
            verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
            return verdict
        run(["git", "apply", patch_file], wt_base)

        base_outcome, _base_n, base_log = run_targeted_tests(wt_base, test_names, doctests_touched, target_dir)
        verdict["base_outcome"] = base_outcome

        run(["git", "worktree", "add", "--detach", "--quiet", wt_head, head], repo)
        head_outcome, head_n, head_log = run_targeted_tests(wt_head, test_names, doctests_touched, target_dir)
        verdict["head_outcome"] = head_outcome

        if head_outcome != "PASSED" or head_n < 1:
            verdict["ok"] = False
            verdict["reason"] = f"affected tests did not pass on {head} (outcome={head_outcome}, ran={head_n}).\n{head_log[-1000:]}"
        elif mode == "fix":
            if base_outcome == "RUNTIME_FAIL":
                verdict["ok"] = True
                verdict["reason"] = f"Causal RED->GREEN confirmed ({len(test_names)} test(s) failed at runtime on {base} and passed on {head})."
            elif base_outcome == "INFRA_ERROR":
                verdict["ok"] = False
                verdict["reason"] = (
                    f"BASE + test_diff hit an infrastructure error before running targeted tests (not a semantic RED witness).\n{base_log[-800:]}"
                )
            elif base_outcome == "COMPILE_ERROR":
                verdict["ok"] = False
                verdict["reason"] = (
                    f"BASE + test_diff failed to compile (not a semantic RED witness). "
                    f"Test through the existing public API, or use --mode api if adding new public symbols.\n{base_log[-800:]}"
                )
            elif base_outcome == "PASSED":
                verdict["ok"] = False
                verdict["reason"] = f"No causal witness: affected test(s) {test_names} ALREADY PASSED on {base}!"
            else:
                verdict["ok"] = False
                verdict["reason"] = f"No causal witness on {base} (outcome={base_outcome})."
        elif mode == "api":
            if base_outcome in ("RUNTIME_FAIL", "COMPILE_ERROR"):
                verdict["ok"] = True
                note = " (compile-gated on BASE; pair with Rule 2 semantic fault planting)" if base_outcome == "COMPILE_ERROR" else ""
                verdict["reason"] = f"API commit verified GREEN on {head}{note}."
            else:
                verdict["ok"] = False
                verdict["reason"] = f"Unexpected BASE outcome {base_outcome} for mode=api."
        else:
            # refactor / perf with test additions
            verdict["ok"] = True
            verdict["reason"] = f"{mode} commit verified GREEN on {head} (BASE outcome={base_outcome})."
    finally:
        run(["git", "worktree", "remove", "--force", wt_base], repo, check=False)
        run(["git", "worktree", "remove", "--force", wt_head], repo, check=False)
        shutil.rmtree(tmp, ignore_errors=True)

    verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
    return verdict


def main():
    ap = argparse.ArgumentParser(description="SSF Causal Testing red->green split check")
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--base", default="HEAD~1")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--mode", choices=["fix", "api", "perf", "refactor"], default=None)
    ap.add_argument("--target-dir", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    repo = os.path.abspath(args.repo)
    mode = args.mode or infer_mode(repo, args.base, args.head)
    target_dir = args.target_dir or os.path.join(repo, "target", "causal")

    verdict = check_causal(repo, args.base, args.head, mode, target_dir)
    if args.json:
        print(json.dumps(verdict, indent=2))
    else:
        status = "PASS" if verdict["ok"] else "FAIL"
        print(f"causal_check [{status}] mode={verdict['mode']} base={verdict['base_outcome']} head={verdict['head_outcome']} ({verdict['elapsed_s']}s)")
        print(f"  tests:  {verdict['affected_tests']}")
        print(f"  detail: {verdict['reason']}")
    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
