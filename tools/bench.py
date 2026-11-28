#!/usr/bin/env python3
"""Reproducible head-to-head benchmark suite:
Standard Git (SHA1DC + zlib) vs. git-bolt Stage 4 (b3-only post-SHA-1 mode).

Usage:
    python3 tools/bench.py
"""

import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOLT = os.path.join(ROOT, "target", "release", "git-bolt")
GIT = shutil.which("git", path="/opt/homebrew/bin:/usr/local/bin:/usr/bin") or "git"


def run(cmd, cwd, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r.stdout


def dir_size_bytes(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            p = os.path.join(root, f)
            if not os.path.islink(p):
                total += os.path.getsize(p)
    return total


def bench(fn, repeats=5, warmup=1):
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples), min(samples), max(samples)


def fmt_row(label, g_ms, b_ms, extra=""):
    ratio = g_ms / b_ms if b_ms > 0 else 0.0
    verdict = f"{ratio:.2f}x faster" if ratio >= 1.0 else f"{1.0/ratio:.2f}x slower"
    print(f"  {label:<40}  git={g_ms:8.2f} ms   bolt={b_ms:8.2f} ms   ({verdict}){extra}")


def main():
    if not os.path.isfile(BOLT):
        print("Building release git-bolt...", file=sys.stderr)
        run(["cargo", "build", "--release", "--locked", "--offline"], ROOT)

    git_ver = run([GIT, "--version"], ROOT).strip()
    bolt_ver = run([BOLT, "--version"], ROOT).strip()
    print(f"Host:     {platform.system()} {platform.machine()} ({platform.release()})")
    print(f"Baseline: {git_ver} (SHA1DC + zlib)")
    print(f"Target:   {bolt_ver} (Stage 4 b3-only, blake3-servil-core 0.11.0, CODEC_RAW=0, single-threaded)")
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
        # Workload A: Real Rust repository (`/private/var/root/signet` or self)
        # =====================================================================
        src_real = "/private/var/root/signet" if os.path.isdir("/private/var/root/signet/.git") else ROOT
        git_a = os.path.join(tmp, "a-git")
        bolt_a = os.path.join(tmp, "a-bolt")
        run([GIT, "clone", "--no-hardlinks", "--quiet", src_real, git_a], tmp, env)
        run([GIT, "gc", "--aggressive", "--quiet"], git_a, env)

        t0 = time.perf_counter()
        up_a = run([BOLT, "upgrade", "--b3-only", "--out", bolt_a], git_a, env)
        cutover_a_ms = (time.perf_counter() - t0) * 1000.0

        git_a_sz = dir_size_bytes(os.path.join(git_a, ".git")) / (1024 * 1024)
        bolt_a_sz = dir_size_bytes(os.path.join(bolt_a, ".git")) / (1024 * 1024)
        print(f"=== Workload A: Real Rust repo ({os.path.basename(src_real)}) ===")
        for line in up_a.strip().splitlines()[1:4]:
            print(f"  {line.strip()}")
        print(f"  One-time Stage 3 -> Stage 4 cutover: {cutover_a_ms:.1f} ms")
        print(f"  .git storage size: git={git_a_sz:.2f} MiB (zlib+delta) vs bolt={bolt_a_sz:.2f} MiB (CODEC_RAW=0, uncompressed)")

        g_st, _, _ = bench(lambda: run([GIT, "status", "--porcelain"], git_a, env), repeats=7)
        b_st, _, _ = bench(lambda: run([BOLT, "status"], bolt_a, env), repeats=7)
        fmt_row("status (clean working tree)", g_st, b_st)

        g_log, _, _ = bench(lambda: run([GIT, "log", "-n", "40", "--oneline"], git_a, env), repeats=7)
        b_log, _, _ = bench(lambda: run([BOLT, "log", "-n", "40"], bolt_a, env), repeats=7)
        fmt_row("log -n 40", g_log, b_log)

        g_fsck, _, _ = bench(lambda: run([GIT, "fsck", "--full"], git_a, env), repeats=5)
        b_fsck, _, _ = bench(lambda: run([BOLT, "fsck"], bolt_a, env), repeats=5)
        fmt_row("fsck --full (full integrity audit)", g_fsck, b_fsck)

        def g_clone_a():
            d = os.path.join(tmp, "ca-g")
            shutil.rmtree(d, ignore_errors=True)
            run([GIT, "clone", "--quiet", f"file://{git_a}", d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        def b_clone_a():
            d = os.path.join(tmp, "ca-b")
            shutil.rmtree(d, ignore_errors=True)
            run([BOLT, "clone", bolt_a, d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        g_cln, _, _ = bench(g_clone_a, repeats=5)
        b_cln, _, _ = bench(b_clone_a, repeats=5)
        fmt_row("clone (file:// wire + verify + checkout)", g_cln, b_cln)

        # Small 4 KiB source edit + add + commit
        payload_4k = b"// edit\n" * 512
        g_edit_times, b_edit_times = [], []
        for idx in range(5):
            data = payload_4k + f"// iter {idx}\n".encode()
            with open(os.path.join(git_a, "bench_edit.txt"), "wb") as f:
                f.write(data)
            t0 = time.perf_counter()
            run([GIT, "add", "bench_edit.txt"], git_a, env)
            run([GIT, "commit", "-q", "-m", f"edit {idx}"], git_a, env)
            g_edit_times.append((time.perf_counter() - t0) * 1000.0)

            with open(os.path.join(bolt_a, "bench_edit.txt"), "wb") as f:
                f.write(data)
            t0 = time.perf_counter()
            run([BOLT, "add", "bench_edit.txt"], bolt_a, env)
            run([BOLT, "commit", "-m", f"edit {idx}"], bolt_a, env)
            b_edit_times.append((time.perf_counter() - t0) * 1000.0)
        fmt_row("add + commit (4 KiB source edit)", statistics.median(g_edit_times), statistics.median(b_edit_times))
        print()

        # =====================================================================
        # Workload B: 64 MiB mixed repo (1,000 source files + 32 x 2 MiB mixed assets)
        # =====================================================================
        print("=== Workload B: 64 MiB mixed repo (1,000 .rs files + 32 x 2 MiB assets) ===")
        src_b = os.path.join(tmp, "b-src")
        os.makedirs(os.path.join(src_b, "src"))
        os.makedirs(os.path.join(src_b, "assets"))
        for i in range(1000):
            with open(os.path.join(src_b, "src", f"m_{i:04d}.rs"), "w") as f:
                f.write(f"pub fn compute_{i}(x: u64) -> u64 {{ x.wrapping_mul({i + 17}) ^ 0x9e3779b9 }}\n" * 20)
        for i in range(32):
            with open(os.path.join(src_b, "assets", f"asset_{i:02d}.bin"), "wb") as f:
                f.write(os.urandom(2 * 1024 * 1024))

        git_b = os.path.join(tmp, "b-git")
        bolt_b = os.path.join(tmp, "b-bolt")
        shutil.copytree(src_b, git_b)
        shutil.copytree(src_b, bolt_b)

        t0 = time.perf_counter()
        run([GIT, "init", "-b", "main", "-q"], git_b, env)
        run([GIT, "add", "."], git_b, env)
        run([GIT, "commit", "-q", "-m", "initial 64 MiB mixed repo"], git_b, env)
        g_init_b = (time.perf_counter() - t0) * 1000.0
        run([GIT, "gc", "--quiet"], git_b, env)

        t0 = time.perf_counter()
        run([BOLT, "init", bolt_b], tmp, env)
        run([BOLT, "add", "."], bolt_b, env)
        run([BOLT, "commit", "-m", "initial 64 MiB mixed repo"], bolt_b, env)
        b_init_b = (time.perf_counter() - t0) * 1000.0
        fmt_row("init + add + commit (64 MiB, 1,032 files)", g_init_b, b_init_b)

        g_stb, _, _ = bench(lambda: run([GIT, "status", "--porcelain"], git_b, env), repeats=5)
        b_stb, _, _ = bench(lambda: run([BOLT, "status"], bolt_b, env), repeats=5)
        fmt_row("status (clean, 1,032 tracked files)", g_stb, b_stb)

        # Modify a 4 MiB file (same size, mtime changed -> forces BOTH git and bolt to re-hash 2 MiB!)
        mod2m = os.urandom(2 * 1024 * 1024)
        with open(os.path.join(git_b, "assets", "asset_00.bin"), "wb") as f:
            f.write(mod2m)
        with open(os.path.join(bolt_b, "assets", "asset_00.bin"), "wb") as f:
            f.write(mod2m)
        g_mod, _, _ = bench(lambda: run([GIT, "status", "--porcelain"], git_b, env), repeats=5)
        b_mod, _, _ = bench(lambda: run([BOLT, "status"], bolt_b, env), repeats=5)
        fmt_row("status (same-size dirty 2 MiB re-hash)", g_mod, b_mod)
        run([GIT, "checkout", "--", "assets/asset_00.bin"], git_b, env)
        run([BOLT, "checkout", "HEAD"], bolt_b, env)

        g_fsck_b, _, _ = bench(lambda: run([GIT, "fsck", "--full"], git_b, env), repeats=5)
        b_fsck_b, _, _ = bench(lambda: run([BOLT, "fsck"], bolt_b, env), repeats=5)
        fmt_row("fsck --full (64 MiB mixed repo)", g_fsck_b, b_fsck_b)

        def g_clone_b():
            d = os.path.join(tmp, "cb-g")
            shutil.rmtree(d, ignore_errors=True)
            run([GIT, "clone", "--quiet", f"file://{git_b}", d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        def b_clone_b():
            d = os.path.join(tmp, "cb-b")
            shutil.rmtree(d, ignore_errors=True)
            run([BOLT, "clone", bolt_b, d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        g_clnb, _, _ = bench(g_clone_b, repeats=3)
        b_clnb, _, _ = bench(b_clone_b, repeats=3)
        fmt_row("clone (file:// wire + verify + checkout)", g_clnb, b_clnb)

        # Add a fresh 16 MiB incompressible blob
        blob16 = os.urandom(16 * 1024 * 1024)
        with open(os.path.join(git_b, "new16.bin"), "wb") as f:
            f.write(blob16)
        with open(os.path.join(bolt_b, "new16.bin"), "wb") as f:
            f.write(blob16)
        t0 = time.perf_counter()
        run([GIT, "add", "new16.bin"], git_b, env)
        run([GIT, "commit", "-q", "-m", "add 16 MiB blob"], git_b, env)
        g_16 = (time.perf_counter() - t0) * 1000.0
        t0 = time.perf_counter()
        run([BOLT, "add", "new16.bin"], bolt_b, env)
        run([BOLT, "commit", "-m", "add 16 MiB blob"], bolt_b, env)
        b_16 = (time.perf_counter() - t0) * 1000.0
        fmt_row("add + commit (16 MiB binary blob)", g_16, b_16)
        print()

        # =====================================================================
        # Workload C: 128 MiB binary/model asset repository (16 x 8 MiB blobs)
        # =====================================================================
        print("=== Workload C: 128 MiB binary asset repo (16 x 8 MiB random blobs) ===")
        src_c = os.path.join(tmp, "c-src")
        os.makedirs(src_c)
        for i in range(16):
            with open(os.path.join(src_c, f"shard_{i:02d}.bin"), "wb") as f:
                f.write(os.urandom(8 * 1024 * 1024))
        git_c = os.path.join(tmp, "c-git")
        bolt_c = os.path.join(tmp, "c-bolt")
        shutil.copytree(src_c, git_c)
        shutil.copytree(src_c, bolt_c)

        t0 = time.perf_counter()
        run([GIT, "init", "-b", "main", "-q"], git_c, env)
        run([GIT, "add", "."], git_c, env)
        run([GIT, "commit", "-q", "-m", "initial 128 MiB"], git_c, env)
        g_init_c = (time.perf_counter() - t0) * 1000.0
        run([GIT, "gc", "--quiet"], git_c, env)

        t0 = time.perf_counter()
        run([BOLT, "init", bolt_c], tmp, env)
        run([BOLT, "add", "."], bolt_c, env)
        run([BOLT, "commit", "-m", "initial 128 MiB"], bolt_c, env)
        b_init_c = (time.perf_counter() - t0) * 1000.0
        fmt_row("init + add + commit (128 MiB)", g_init_c, b_init_c, f"  [{128.0/(g_init_c/1000):.0f} vs {128.0/(b_init_c/1000):.0f} MB/s]")

        g_fsck_c, _, _ = bench(lambda: run([GIT, "fsck", "--full"], git_c, env), repeats=3)
        b_fsck_c, _, _ = bench(lambda: run([BOLT, "fsck"], bolt_c, env), repeats=3)
        fmt_row("fsck --full (128 MiB audit)", g_fsck_c, b_fsck_c, f"  [{128.0/(g_fsck_c/1000):.0f} vs {128.0/(b_fsck_c/1000):.0f} MB/s]")

        def g_clone_c():
            d = os.path.join(tmp, "cc-g")
            shutil.rmtree(d, ignore_errors=True)
            run([GIT, "clone", "--quiet", f"file://{git_c}", d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        def b_clone_c():
            d = os.path.join(tmp, "cc-b")
            shutil.rmtree(d, ignore_errors=True)
            run([BOLT, "clone", bolt_c, d], tmp, env)
            shutil.rmtree(d, ignore_errors=True)

        g_clnc, _, _ = bench(g_clone_c, repeats=3)
        b_clnc, _, _ = bench(b_clone_c, repeats=3)
        fmt_row("clone (128 MiB wire + verify + checkout)", g_clnc, b_clnc, f"  [{128.0/(g_clnc/1000):.0f} vs {128.0/(b_clnc/1000):.0f} MB/s]")
        print()

        # =====================================================================
        # Workload D: Deep commit history (300 sequential commits) + Stage 1 overlay cost
        # =====================================================================
        print("=== Workload D: Deep history (300 commits) & Stage 1 overlay overhead ===")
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
        run([BOLT, "upgrade", "--b3-only", "--out", bolt_d], git_d, env)

        g_log_d, _, _ = bench(lambda: run([GIT, "log", "-n", "300", "--oneline"], git_d, env), repeats=5)
        b_log_d, _, _ = bench(lambda: run([BOLT, "log", "-n", "300"], bolt_d, env), repeats=5)
        fmt_row("log -n 300 (history walk)", g_log_d, b_log_d)

        g_fsck_d, _, _ = bench(lambda: run([GIT, "fsck", "--full"], git_d, env), repeats=5)
        b_fsck_d, _, _ = bench(lambda: run([BOLT, "fsck"], bolt_d, env), repeats=5)
        fmt_row("fsck --full (300 commits, 900 objects)", g_fsck_d, b_fsck_d)

        # Stage 1 invisible overlay per-commit overhead on stock Git
        git_ov = os.path.join(tmp, "d-overlay")
        run([GIT, "clone", "--no-hardlinks", "--quiet", git_a, git_ov], tmp, env)
        plain_ts, bolt_ts = [], []
        for i in range(5):
            with open(os.path.join(git_ov, "ov.txt"), "w") as f:
                f.write(f"plain {i}\n")
            run([GIT, "add", "ov.txt"], git_ov, env)
            t0 = time.perf_counter()
            run([GIT, "commit", "-q", "-m", f"plain {i}"], git_ov, env)
            plain_ts.append((time.perf_counter() - t0) * 1000.0)
        run([BOLT, "enable", "--local"], git_ov, env)
        for i in range(5):
            with open(os.path.join(git_ov, "ov.txt"), "w") as f:
                f.write(f"bolt {i}\n")
            run([GIT, "add", "ov.txt"], git_ov, env)
            t0 = time.perf_counter()
            run([GIT, "commit", "-q", "-m", f"bolt {i}"], git_ov, env)
            bolt_ts.append((time.perf_counter() - t0) * 1000.0)
        print(f"  Stage 1 overlay single-commit cost:       plain git={statistics.median(plain_ts):.2f} ms   git+bolt-hook={statistics.median(bolt_ts):.2f} ms   (+{statistics.median(bolt_ts)-statistics.median(plain_ts):.2f} ms)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
