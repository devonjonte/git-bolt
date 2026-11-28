#!/usr/bin/env python3
"""Planted-fault verification controls for git-bolt (Stages 1-3 AND Stage 4 b3-only)."""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "stage1_skip_bolt_tree_compare",
        "src/overlay.rs",
        "if actual_tree != *expected_tree {",
        "if false && actual_tree != *expected_tree {",
    ),
    (
        "stage1_skip_bolt_parent_compare",
        "src/overlay.rs",
        "if actual_p != *exp_p {",
        "if false && actual_p != *exp_p {",
    ),
    (
        "stage3_ignore_missing_error_policy",
        "src/overlay.rs",
        '"error" => return Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),',
        '"error" => {},',
    ),
    (
        "stage3_ignore_malformed_ref_tx_line",
        "src/overlay.rs",
        'return Err("malformed reference-transaction record: missing second ASCII space".into());',
        "continue;",
    ),
    (
        "stage3_disable_no_shallow_enforcement",
        "src/overlay.rs",
        "let is_graft = allow_shallow && repo.shallow.contains(&oid);",
        "let is_graft = repo.shallow.contains(&oid);",
    ),
    (
        "stage3_allow_conflicting_expect_pin",
        "src/overlay.rs",
        '    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {\n        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))\n    })?;',
        "    let want_dig = expected_digest.copied().or(pin_dig);",
    ),
    (
        "stage4_skip_b3pack_chunk_check",
        "src/b3_store/pack.rs",
        "if actual != stored_hashes[ci] {",
        "if false && actual != stored_hashes[ci] {",
    ),
    (
        "stage4_skip_b3pack_object_oid_check",
        "src/b3_store/pack.rs",
        "if actual != e.oid {",
        "if false && actual != e.oid {",
    ),
    (
        "stage4_skip_b3wire_chunk_verify",
        "src/b3_store/wire.rs",
        "if actual != want {",
        "if false && actual != want {",
    ),
    (
        "stage4_skip_b3index_checksum",
        "src/b3_store/index.rs",
        "if actual_sum != stored_sum {",
        "if false && actual_sum != stored_sum {",
    ),
    (
        "stage4_skip_legacy_map_checksum",
        "src/b3_store/audit.rs",
        "if actual_sum != stored_sum {",
        "if false && actual_sum != stored_sum {",
    ),
    (
        "stage4_skip_audit_log_tamper_check",
        "src/b3_store/audit.rs",
        "if computed != entry_b3 {",
        "if false && computed != entry_b3 {",
    ),
]


def main():
    tmp = tempfile.mkdtemp(prefix="git-bolt-controls-")
    try:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
        target_dir = os.path.join(tmp, "target")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir

        base = subprocess.run(["cargo", "nextest", "run", "--locked", "--no-fail-fast"], cwd=work, env=env, capture_output=True, text=True)
        if base.returncode != 0:
            print("FAIL: clean baseline did not pass!", file=sys.stderr)
            print(base.stdout, file=sys.stderr)
            print(base.stderr, file=sys.stderr)
            return 1

        caught = 0
        for name, rel_path, old, new in CONTROLS:
            full = os.path.join(work, rel_path)
            orig = open(full).read()
            if orig.count(old) != 1:
                print(f"FAIL: control {name}: pattern appeared {orig.count(old)} times in {rel_path}", file=sys.stderr)
                return 1
            open(full, "w").write(orig.replace(old, new, 1))
            try:
                res = subprocess.run(["cargo", "nextest", "run", "--locked"], cwd=work, env=env, capture_output=True, text=True)
            finally:
                open(full, "w").write(orig)

            if res.returncode == 0:
                print(f"FAIL: planted fault {name} was NOT caught!", file=sys.stderr)
                return 1
            if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
                print(f"FAIL: planted fault {name} exited {res.returncode} (expected 100):\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            caught += 1
            print(f"  CAUGHT ({caught}/{len(CONTROLS)}): {name}")

        print(f"PASS: all {caught}/{len(CONTROLS)} planted faults caught.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
