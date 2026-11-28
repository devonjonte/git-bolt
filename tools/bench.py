#!/usr/bin/env python3
"""Reproducible benchmark suite for git-bolt.

Compares three configurations on four self-contained workloads:
  1. Stock Git (default: SHA1DC + zlib + delta compression)
  2. Stock Git with compression disabled (core.compression=0, core.looseCompression=0,
     pack.compression=0) to isolate SHA1DC from zlib CPU cost
  3. git-bolt BLAKE3-only mode (single-threaded blake3-servil-core, uncompressed packs)

Also measures overlay-mode (hook) commit and fetch overhead on stock Git, plus
one-time conversion time and `.git` disk usage on all four workloads.

Usage:
    python3 tools/bench.py
"""

import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOLT = os.path.join(ROOT, "target", "release", "git-bolt")
GIT = shutil.which("git", path="/opt/homebrew/bin:/usr/local/bin:/usr/bin") or "git"

GIT_NO_COMP = [
    "-c", "core.compression=0",
    "-c", "core.looseCompression=0",
    "-c", "pack.compression=0",
]


def run(cmd, cwd, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r.stdout


def dir_size_mib(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            p = os.path.join(root, f)
            if not os.path.islink(p):
                total += os.path.getsize(p)
    return total / (1024.0 * 1024.0)


def bench_interleaved(fns, repeats=5, warmup=1):
    """Run callables interleaved (warmup rounds, then measured rounds).
    Returns dict[name] -> (median_ms, min_ms, max_ms).
    """
    names = list(fns.keys())
    for _ in range(warmup):
        for n in names:
            fns[n]()
    samples = {n: [] for n in names}
    for _ in range(repeats):
        for n in names:
            t0 = time.perf_counter()
            fns[n]()
            samples[n].append((time.perf_counter() - t0) * 1000.0)
    return {
        n: (statistics.median(v), min(v), max(v))
        for n, v in samples.items()
    }


def fmt_ms(stat):
    med, lo, hi = stat
    return f"{med:7.2f} ms [{lo:6.2f}-{hi:6.2f}]"


def print_row3(label, res, extra=""):
    g = res["git"][0]
    g0 = res["git_nocomp"][0]
    b = res["bolt"][0]
    r_def = g / b if b > 0 else 0.0
    r_iso = g0 / b if b > 0 else 0.0
    print(
        f"  {label:<36} "
        f"git={fmt_ms(res['git'])}  "
        f"git(c=0)={fmt_ms(res['git_nocomp'])}  "
        f"bolt={fmt_ms(res['bolt'])}  "
        f"(vs git: {r_def:.2f}x, vs c=0: {r_iso:.2f}x){extra}"
    )


def print_row2(label, res, extra=""):
    g = res["git"][0]
    b = res["bolt"][0]
    r = g / b if b > 0 else 0.0
    print(
        f"  {label:<36} "
        f"git={fmt_ms(res['git'])}  "
        f"bolt={fmt_ms(res['bolt'])}  "
        f"(vs git: {r:.2f}x){extra}"
    )


def det_bytes(seed, size):
    """Deterministic pseudo-random incompressible bytes."""
    rng = random.Random(seed)
    return rng.randbytes(size)


def create_git_repo_from_tree(src_dir, dst_dir, env, no_comp=False, commit_msg="initial"):
    shutil.copytree(src_dir, dst_dir)
    prefix = [GIT] + (GIT_NO_COMP if no_comp else [])
    t0 = time.perf_counter()
    run(prefix + ["init", "-b", "main", "-q"], dst_dir, env)
    if no_comp:
        run([GIT, "config", "core.compression", "0"], dst_dir, env)
        run([GIT, "config", "core.looseCompression", "0"], dst_dir, env)
        run([GIT, "config", "pack.compression", "0"], dst_dir, env)
    run(prefix + ["add", "."], dst_dir, env)
    run(prefix + ["commit", "-q", "-m", commit_msg], dst_dir, env)
    dt = (time.perf_counter() - t0) * 1000.0
    run(prefix + ["gc", "--quiet"], dst_dir, env)
    return dt


def create_bolt_repo_from_tree(src_dir, dst_dir, env, commit_msg="initial"):
    shutil.copytree(src_dir, dst_dir)
    t0 = time.perf_counter()
    run([BOLT, "init", dst_dir], os.path.dirname(dst_dir), env)
    run([BOLT, "add", "."], dst_dir, env)
    run([BOLT, "commit", "-m", commit_msg], dst_dir, env)
    return (time.perf_counter() - t0) * 1000.0


def main():
    if not os.path.isfile(BOLT):
        print("Building release git-bolt...", file=sys.stderr)
        run(["cargo", "build", "--release", "--locked", "--offline"], ROOT)

    git_ver = run([GIT, "--version"], ROOT).strip()
    bolt_ver = run([BOLT, "--version"], ROOT).strip()
    print(f"Host:       {platform.system()} {platform.machine()} ({platform.release()})")
    print(f"Git:        {git_ver}")
    print(f"git-bolt:   {bolt_ver}")
    print("Note:       All operations run sequentially with warm filesystem cache; repeated")
    print("            operations interleave git, git(compression=0), and bolt in each round.")
    print("            Reported values are median [min-max]. Stock Git uses default pack.threads")
    print("            (which defaults to available cores for delta compression during pack-objects).")
    print()

    tmp = tempfile.mkdtemp(prefix="git-bolt-bench-")
    try:
        home = os.path.join(tmp, "home")
        os.makedirs(home)
        env = {
            "HOME": home,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Bench",
            "GIT_AUTHOR_EMAIL": "bench@example.org",
            "GIT_COMMITTER_NAME": "Bench",
            "GIT_COMMITTER_EMAIL": "bench@example.org",
        }

        # =====================================================================
        # Workload A: Small source repository (50 commits, 40 files, ~800 objects)
        # =====================================================================
        print("=== Workload A: Small source repo (50 commits, 40 source files) ===")
        git_a = os.path.join(tmp, "a-git")
        git_a0 = os.path.join(tmp, "a-git0")
        bolt_a = os.path.join(tmp, "a-bolt")
        os.makedirs(os.path.join(git_a, "src"))
        run([GIT, "init", "-b", "main", "-q"], git_a, env)
        for i in range(40):
            with open(os.path.join(git_a, "src", f"mod_{i:02d}.rs"), "w") as f:
                f.write(
                    f"// Module {i}\n"
                    + "".join(
                        f"pub fn f_{i}_{j}(x: u64) -> u64 {{ x.wrapping_mul({i * 31 + j + 7}) ^ 0x9e3779b9 }}\n"
                        for j in range(40)
                    )
                )
        run([GIT, "add", "."], git_a, env)
        run([GIT, "commit", "-q", "-m", "initial import"], git_a, env)
        for c in range(1, 50):
            target = os.path.join(git_a, "src", f"mod_{c % 40:02d}.rs")
            with open(target, "a") as f:
                f.write(f"pub fn rev_{c}(x: u64) -> u64 {{ x.wrapping_add({c}) }}\n")
            run([GIT, "add", target], git_a, env)
            run([GIT, "commit", "-q", "-m", f"revision {c}"], git_a, env)
        run([GIT, "gc", "--aggressive", "--quiet"], git_a, env)

        # Uncompressed clone of git_a for c=0 baseline
        run([GIT] + GIT_NO_COMP + ["clone", "--no-hardlinks", "--quiet", git_a, git_a0], tmp, env)
        run([GIT, "config", "core.compression", "0"], git_a0, env)
        run([GIT, "config", "core.looseCompression", "0"], git_a0, env)
        run([GIT, "config", "pack.compression", "0"], git_a0, env)
        run([GIT] + GIT_NO_COMP + ["repack", "-a", "-d", "-f", "-q"], git_a0, env)

        t0 = time.perf_counter()
        up_a = run([BOLT, "upgrade", "--b3-only", "--out", bolt_a], git_a, env)
        cut_a = (time.perf_counter() - t0) * 1000.0
        for line in up_a.strip().splitlines()[2:4]:
            print(f"  {line.strip()}")
        print(
            f"  Conversion time: {cut_a:.1f} ms | "
            f".git size: git={dir_size_mib(os.path.join(git_a, '.git')):.2f} MiB, "
            f"git(c=0)={dir_size_mib(os.path.join(git_a0, '.git')):.2f} MiB, "
            f"bolt={dir_size_mib(os.path.join(bolt_a, '.git')):.2f} MiB"
        )

        print_row3(
            "status (clean working tree)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "status", "--porcelain"], git_a, env),
                    "git_nocomp": lambda: run([GIT, "status", "--porcelain"], git_a0, env),
                    "bolt": lambda: run([BOLT, "status"], bolt_a, env),
                },
                repeats=7,
            ),
        )
        print_row3(
            "log -n 50",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "log", "-n", "50", "--oneline"], git_a, env),
                    "git_nocomp": lambda: run([GIT, "log", "-n", "50", "--oneline"], git_a0, env),
                    "bolt": lambda: run([BOLT, "log", "-n", "50"], bolt_a, env),
                },
                repeats=7,
            ),
        )
        print_row3(
            "fsck --full",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "fsck", "--full"], git_a, env),
                    "git_nocomp": lambda: run([GIT, "fsck", "--full"], git_a0, env),
                    "bolt": lambda: run([BOLT, "fsck"], bolt_a, env),
                },
                repeats=5,
            ),
        )

        def clone_git(src, tag, nocomp=False):
            d = os.path.join(tmp, f"cln-{tag}")
            shutil.rmtree(d, ignore_errors=True)
            cmd = [GIT] + (GIT_NO_COMP if nocomp else []) + ["clone", "--quiet", f"file://{src}", d]
            run(cmd, tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        def clone_bolt(src, tag):
            d = os.path.join(tmp, f"cln-{tag}")
            shutil.rmtree(d, ignore_errors=True)
            run([BOLT, "clone", src, d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        print_row3(
            "clone (file:// wire + checkout)",
            bench_interleaved(
                {
                    "git": lambda: clone_git(git_a, "ga"),
                    "git_nocomp": lambda: clone_git(git_a0, "ga0", nocomp=True),
                    "bolt": lambda: clone_bolt(bolt_a, "ba"),
                },
                repeats=5,
            ),
        )

        # 4 KiB edit + add + commit (interleaved 5 rounds after 1 warmup)
        payload_4k = b"// edit\n" * 512
        edit_idx = [0]

        def edit_git(repo, nocomp=False):
            i = edit_idx[0]
            with open(os.path.join(repo, "bench_edit.txt"), "wb") as f:
                f.write(payload_4k + f"// iter {i}\n".encode())
            prefix = [GIT] + (GIT_NO_COMP if nocomp else [])
            run(prefix + ["add", "bench_edit.txt"], repo, env)
            run(prefix + ["commit", "-q", "-m", f"edit {i}"], repo, env)

        def edit_bolt(repo):
            i = edit_idx[0]
            with open(os.path.join(repo, "bench_edit.txt"), "wb") as f:
                f.write(payload_4k + f"// iter {i}\n".encode())
            run([BOLT, "add", "bench_edit.txt"], repo, env)
            run([BOLT, "commit", "-m", f"edit {i}"], repo, env)
            edit_idx[0] += 1

        print_row3(
            "add + commit (4 KiB edit)",
            bench_interleaved(
                {
                    "git": lambda: edit_git(git_a, False),
                    "git_nocomp": lambda: edit_git(git_a0, True),
                    "bolt": lambda: edit_bolt(bolt_a),
                },
                repeats=5,
            ),
        )
        print()

        # =====================================================================
        # Workload B: 64 MiB mixed repo (1,000 .rs files + 32 x 2 MiB assets)
        # =====================================================================
        print("=== Workload B: 64 MiB mixed repo (1,000 .rs files + 32 x 2 MiB binary assets) ===")
        src_b = os.path.join(tmp, "b-src")
        os.makedirs(os.path.join(src_b, "src"))
        os.makedirs(os.path.join(src_b, "assets"))
        for i in range(1000):
            with open(os.path.join(src_b, "src", f"m_{i:04d}.rs"), "w") as f:
                f.write(f"pub fn compute_{i}(x: u64) -> u64 {{ x.wrapping_mul({i + 17}) ^ 0x9e3779b9 }}\n" * 20)
        for i in range(32):
            with open(os.path.join(src_b, "assets", f"asset_{i:02d}.bin"), "wb") as f:
                f.write(det_bytes(1000 + i, 2 * 1024 * 1024))

        # Measure init+add+commit across 3 interleaved rounds (warm copy)
        def init_b_git(nocomp):
            d = os.path.join(tmp, "b-tmp-g")
            shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(src_b, d)
            prefix = [GIT] + (GIT_NO_COMP if nocomp else [])
            t0 = time.perf_counter()
            run(prefix + ["init", "-b", "main", "-q"], d, env)
            run(prefix + ["add", "."], d, env)
            run(prefix + ["commit", "-q", "-m", "initial 64 MiB"], d, env)
            dt = (time.perf_counter() - t0) * 1000.0
            shutil.rmtree(d, ignore_errors=True)
            return dt

        def init_b_bolt():
            d = os.path.join(tmp, "b-tmp-b")
            shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(src_b, d)
            t0 = time.perf_counter()
            run([BOLT, "init", d], tmp, env)
            run([BOLT, "add", "."], d, env)
            run([BOLT, "commit", "-m", "initial 64 MiB"], d, env)
            dt = (time.perf_counter() - t0) * 1000.0
            shutil.rmtree(d, ignore_errors=True)
            return dt

        # Warmup + 3 measured rounds
        init_b_git(False); init_b_git(True); init_b_bolt()
        ib_g, ib_g0, ib_b = [], [], []
        for _ in range(3):
            ib_g.append(init_b_git(False))
            ib_g0.append(init_b_git(True))
            ib_b.append(init_b_bolt())

        git_b = os.path.join(tmp, "b-git")
        git_b0 = os.path.join(tmp, "b-git0")
        bolt_b = os.path.join(tmp, "b-bolt")
        create_git_repo_from_tree(src_b, git_b, env, no_comp=False)
        create_git_repo_from_tree(src_b, git_b0, env, no_comp=True)
        bolt_b_conv = os.path.join(tmp, "b-bolt-conv")
        t0 = time.perf_counter()
        run([BOLT, "upgrade", "--b3-only", "--out", bolt_b_conv], git_b, env)
        cut_b = (time.perf_counter() - t0) * 1000.0
        shutil.rmtree(bolt_b_conv)
        create_bolt_repo_from_tree(src_b, bolt_b, env)

        print(
            f"  Conversion time: {cut_b:.1f} ms | "
            f".git size: git={dir_size_mib(os.path.join(git_b, '.git')):.2f} MiB, "
            f"git(c=0)={dir_size_mib(os.path.join(git_b0, '.git')):.2f} MiB, "
            f"bolt={dir_size_mib(os.path.join(bolt_b, '.git')):.2f} MiB"
        )
        print_row3(
            "init + add + commit (64 MiB)",
            {
                "git": (statistics.median(ib_g), min(ib_g), max(ib_g)),
                "git_nocomp": (statistics.median(ib_g0), min(ib_g0), max(ib_g0)),
                "bolt": (statistics.median(ib_b), min(ib_b), max(ib_b)),
            },
        )
        print_row3(
            "status (clean, 1,032 files)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "status", "--porcelain"], git_b, env),
                    "git_nocomp": lambda: run([GIT, "status", "--porcelain"], git_b0, env),
                    "bolt": lambda: run([BOLT, "status"], bolt_b, env),
                },
                repeats=5,
            ),
        )
        mod2m = det_bytes(9999, 2 * 1024 * 1024)
        for repo in (git_b, git_b0, bolt_b):
            with open(os.path.join(repo, "assets", "asset_00.bin"), "wb") as f:
                f.write(mod2m)
        print_row3(
            "status (same-size dirty 2 MiB)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "status", "--porcelain"], git_b, env),
                    "git_nocomp": lambda: run([GIT, "status", "--porcelain"], git_b0, env),
                    "bolt": lambda: run([BOLT, "status"], bolt_b, env),
                },
                repeats=5,
            ),
        )
        run([GIT, "checkout", "--", "assets/asset_00.bin"], git_b, env)
        run([GIT, "checkout", "--", "assets/asset_00.bin"], git_b0, env)
        run([BOLT, "checkout", "HEAD"], bolt_b, env)

        print_row3(
            "fsck --full (64 MiB mixed)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "fsck", "--full"], git_b, env),
                    "git_nocomp": lambda: run([GIT, "fsck", "--full"], git_b0, env),
                    "bolt": lambda: run([BOLT, "fsck"], bolt_b, env),
                },
                repeats=5,
            ),
        )
        print_row3(
            "clone (64 MiB wire + checkout)",
            bench_interleaved(
                {
                    "git": lambda: clone_git(git_b, "gb"),
                    "git_nocomp": lambda: clone_git(git_b0, "gb0", nocomp=True),
                    "bolt": lambda: clone_bolt(bolt_b, "bb"),
                },
                repeats=3,
            ),
        )

        # Add a fresh 16 MiB incompressible blob (3 rounds)
        b16_idx = [0]

        def add16_git(repo, nocomp):
            i = b16_idx[0]
            data = det_bytes(5000 + i, 16 * 1024 * 1024)
            p = os.path.join(repo, f"new16_{i}.bin")
            with open(p, "wb") as f:
                f.write(data)
            prefix = [GIT] + (GIT_NO_COMP if nocomp else [])
            t0 = time.perf_counter()
            run(prefix + ["add", f"new16_{i}.bin"], repo, env)
            run(prefix + ["commit", "-q", "-m", f"blob16 {i}"], repo, env)
            return (time.perf_counter() - t0) * 1000.0

        def add16_bolt(repo):
            i = b16_idx[0]
            data = det_bytes(5000 + i, 16 * 1024 * 1024)
            p = os.path.join(repo, f"new16_{i}.bin")
            with open(p, "wb") as f:
                f.write(data)
            t0 = time.perf_counter()
            run([BOLT, "add", f"new16_{i}.bin"], repo, env)
            run([BOLT, "commit", "-m", f"blob16 {i}"], repo, env)
            dt = (time.perf_counter() - t0) * 1000.0
            b16_idx[0] += 1
            return dt

        add16_git(git_b, False); add16_git(git_b0, True); add16_bolt(bolt_b)
        a16_g, a16_g0, a16_b = [], [], []
        for _ in range(3):
            a16_g.append(add16_git(git_b, False))
            a16_g0.append(add16_git(git_b0, True))
            a16_b.append(add16_bolt(bolt_b))
        print_row3(
            "add + commit (16 MiB binary blob)",
            {
                "git": (statistics.median(a16_g), min(a16_g), max(a16_g)),
                "git_nocomp": (statistics.median(a16_g0), min(a16_g0), max(a16_g0)),
                "bolt": (statistics.median(a16_b), min(a16_b), max(a16_b)),
            },
        )
        print()

        # =====================================================================
        # Workload C: 128 MiB binary asset repo (16 x 8 MiB random blobs)
        # =====================================================================
        print("=== Workload C: 128 MiB binary asset repo (16 x 8 MiB random blobs) ===")
        src_c = os.path.join(tmp, "c-src")
        os.makedirs(src_c)
        for i in range(16):
            with open(os.path.join(src_c, f"shard_{i:02d}.bin"), "wb") as f:
                f.write(det_bytes(2000 + i, 8 * 1024 * 1024))

        def init_c_git(nocomp):
            d = os.path.join(tmp, "c-tmp-g")
            shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(src_c, d)
            prefix = [GIT] + (GIT_NO_COMP if nocomp else [])
            t0 = time.perf_counter()
            run(prefix + ["init", "-b", "main", "-q"], d, env)
            run(prefix + ["add", "."], d, env)
            run(prefix + ["commit", "-q", "-m", "initial 128 MiB"], d, env)
            dt = (time.perf_counter() - t0) * 1000.0
            shutil.rmtree(d, ignore_errors=True)
            return dt

        def init_c_bolt():
            d = os.path.join(tmp, "c-tmp-b")
            shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(src_c, d)
            t0 = time.perf_counter()
            run([BOLT, "init", d], tmp, env)
            run([BOLT, "add", "."], d, env)
            run([BOLT, "commit", "-m", "initial 128 MiB"], d, env)
            dt = (time.perf_counter() - t0) * 1000.0
            shutil.rmtree(d, ignore_errors=True)
            return dt

        init_c_git(False); init_c_git(True); init_c_bolt()
        ic_g, ic_g0, ic_b = [], [], []
        for _ in range(3):
            ic_g.append(init_c_git(False))
            ic_g0.append(init_c_git(True))
            ic_b.append(init_c_bolt())

        git_c = os.path.join(tmp, "c-git")
        git_c0 = os.path.join(tmp, "c-git0")
        bolt_c = os.path.join(tmp, "c-bolt")
        create_git_repo_from_tree(src_c, git_c, env, no_comp=False)
        create_git_repo_from_tree(src_c, git_c0, env, no_comp=True)
        bolt_c_conv = os.path.join(tmp, "c-bolt-conv")
        t0 = time.perf_counter()
        run([BOLT, "upgrade", "--b3-only", "--out", bolt_c_conv], git_c, env)
        cut_c = (time.perf_counter() - t0) * 1000.0
        shutil.rmtree(bolt_c_conv)
        create_bolt_repo_from_tree(src_c, bolt_c, env)

        print(
            f"  Conversion time: {cut_c:.1f} ms | "
            f".git size: git={dir_size_mib(os.path.join(git_c, '.git')):.2f} MiB, "
            f"git(c=0)={dir_size_mib(os.path.join(git_c0, '.git')):.2f} MiB, "
            f"bolt={dir_size_mib(os.path.join(bolt_c, '.git')):.2f} MiB"
        )
        print_row3(
            "init + add + commit (128 MiB)",
            {
                "git": (statistics.median(ic_g), min(ic_g), max(ic_g)),
                "git_nocomp": (statistics.median(ic_g0), min(ic_g0), max(ic_g0)),
                "bolt": (statistics.median(ic_b), min(ic_b), max(ic_b)),
            },
        )
        print_row3(
            "fsck --full (128 MiB audit)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "fsck", "--full"], git_c, env),
                    "git_nocomp": lambda: run([GIT, "fsck", "--full"], git_c0, env),
                    "bolt": lambda: run([BOLT, "fsck"], bolt_c, env),
                },
                repeats=3,
            ),
        )
        print_row3(
            "clone (128 MiB wire + checkout)",
            bench_interleaved(
                {
                    "git": lambda: clone_git(git_c, "gc"),
                    "git_nocomp": lambda: clone_git(git_c0, "gc0", nocomp=True),
                    "bolt": lambda: clone_bolt(bolt_c, "bc"),
                },
                repeats=3,
            ),
        )
        print()

        # =====================================================================
        # Workload D: Deep commit history (300 sequential commits)
        # =====================================================================
        print("=== Workload D: Deep history (300 sequential commits, 900 objects) ===")
        git_d = os.path.join(tmp, "d-git")
        bolt_d = os.path.join(tmp, "d-bolt")
        os.makedirs(git_d)
        run([GIT, "init", "-b", "main", "-q"], git_d, env)
        for i in range(300):
            with open(os.path.join(git_d, "counter.txt"), "w") as f:
                f.write(f"revision {i}\n")
            run([GIT, "add", "counter.txt"], git_d, env)
            run([GIT, "commit", "-q", "-m", f"commit {i}"], git_d, env)
        run([GIT, "gc", "--quiet"], git_d, env)
        t0 = time.perf_counter()
        run([BOLT, "upgrade", "--b3-only", "--out", bolt_d], git_d, env)
        cut_d = (time.perf_counter() - t0) * 1000.0
        print(
            f"  Conversion time: {cut_d:.1f} ms | "
            f".git size: git={dir_size_mib(os.path.join(git_d, '.git')):.2f} MiB, "
            f"bolt={dir_size_mib(os.path.join(bolt_d, '.git')):.2f} MiB"
        )
        print_row2(
            "log -n 300",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "log", "-n", "300", "--oneline"], git_d, env),
                    "bolt": lambda: run([BOLT, "log", "-n", "300"], bolt_d, env),
                },
                repeats=5,
            ),
        )
        print_row2(
            "fsck --full (300 commits)",
            bench_interleaved(
                {
                    "git": lambda: run([GIT, "fsck", "--full"], git_d, env),
                    "bolt": lambda: run([BOLT, "fsck"], bolt_d, env),
                },
                repeats=5,
            ),
        )
        print()

        # =====================================================================
        # Cost Before Conversion: Overlay mode (hooks on stock Git)
        # =====================================================================
        print("=== Cost Before Conversion: Overlay mode (hooks on stock Git) ===")
        for label, base_repo in [
            ("commit (small 50-commit repo)", git_a),
            ("commit (64 MiB mixed repo)", git_b),
        ]:
            ov = os.path.join(tmp, f"ov-{abs(hash(label))}")
            run([GIT, "clone", "--no-hardlinks", "--quiet", base_repo, ov], tmp, env)
            plain_ts, hook_ts = [], []
            for i in range(5):
                with open(os.path.join(ov, "ov.txt"), "w") as f:
                    f.write(f"plain {i}\n")
                run([GIT, "add", "ov.txt"], ov, env)
                t0 = time.perf_counter()
                run([GIT, "commit", "-q", "-m", f"plain {i}"], ov, env)
                plain_ts.append((time.perf_counter() - t0) * 1000.0)
            run([BOLT, "enable", "--local"], ov, env)
            for i in range(5):
                with open(os.path.join(ov, "ov.txt"), "w") as f:
                    f.write(f"hook {i}\n")
                run([GIT, "add", "ov.txt"], ov, env)
                t0 = time.perf_counter()
                run([GIT, "commit", "-q", "-m", f"hook {i}"], ov, env)
                hook_ts.append((time.perf_counter() - t0) * 1000.0)
            p_m, p_lo, p_hi = statistics.median(plain_ts), min(plain_ts), max(plain_ts)
            h_m, h_lo, h_hi = statistics.median(hook_ts), min(hook_ts), max(hook_ts)
            print(
                f"  {label:<36} plain={p_m:6.2f} ms [{p_lo:5.2f}-{p_hi:5.2f}]  "
                f"with-hook={h_m:6.2f} ms [{h_lo:5.2f}-{h_hi:5.2f}]  (+{h_m - p_m:.2f} ms)"
            )

        # Fetch overhead with reference-transaction hook enabled on small repo (1 new carrying commit)
        ov_up = os.path.join(tmp, "ov-fetch-up")
        ov_dn_plain = os.path.join(tmp, "ov-fetch-plain")
        ov_dn_hook = os.path.join(tmp, "ov-fetch-hook")
        run([GIT, "clone", "--no-hardlinks", "--quiet", git_a, ov_up], tmp, env)
        run([BOLT, "enable", "--local"], ov_up, env)
        run([GIT, "clone", "--no-hardlinks", "--quiet", ov_up, ov_dn_plain], tmp, env)
        run([GIT, "clone", "--no-hardlinks", "--quiet", ov_up, ov_dn_hook], tmp, env)
        run([BOLT, "enable", "--local"], ov_dn_hook, env)
        run([BOLT, "policy", "--missing", "error", "--local"], ov_dn_hook, env)
        f_plain, f_hook = [], []
        for i in range(5):
            with open(os.path.join(ov_up, "fetch_tick.txt"), "w") as f:
                f.write(f"tick {i}\n")
            run([GIT, "add", "fetch_tick.txt"], ov_up, env)
            run([GIT, "commit", "-q", "-m", f"tick {i}"], ov_up, env)
            t0 = time.perf_counter()
            run([GIT, "fetch", "--quiet", "origin"], ov_dn_plain, env)
            f_plain.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            run([GIT, "fetch", "--quiet", "origin"], ov_dn_hook, env)
            f_hook.append((time.perf_counter() - t0) * 1000.0)
        fp_m, fp_lo, fp_hi = statistics.median(f_plain), min(f_plain), max(f_plain)
        fh_m, fh_lo, fh_hi = statistics.median(f_hook), min(f_hook), max(f_hook)
        print(
            f"  {'fetch 1 commit (small repo)':<36} plain={fp_m:6.2f} ms [{fp_lo:5.2f}-{fp_hi:5.2f}]  "
            f"with-hook={fh_m:6.2f} ms [{fh_lo:5.2f}-{fh_hi:5.2f}]  (+{fh_m - fp_m:.2f} ms)"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
