#!/usr/bin/env python3
"""Overlay-mode overhead benchmark for git-bolt (hook commit & fetch cost on stock Git)."""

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


def run(cmd, cwd, env):
    e = os.environ.copy()
    e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}\nstderr:\n{r.stderr}")
    return r.stdout


def main():
    if not os.path.isfile(BOLT):
        run(["cargo", "build", "--release", "--locked", "--offline"], ROOT, {})
    print(f"Host:     {platform.system()} {platform.machine()} ({platform.release()})")
    print(f"Git:      {run([GIT, '--version'], ROOT, {}).strip()}")
    print(f"git-bolt: {run([BOLT, '--version'], ROOT, {}).strip()}\n")

    tmp = tempfile.mkdtemp(prefix="git-bolt-ovbench-")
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
        repo = os.path.join(tmp, "small")
        os.makedirs(os.path.join(repo, "src"))
        run([GIT, "init", "-b", "main", "-q"], repo, env)
        for i in range(40):
            with open(os.path.join(repo, "src", f"m_{i:02d}.rs"), "w") as f:
                f.write("pub fn f(x: u64) -> u64 { x.wrapping_add(1) }\n" * 40)
        run([GIT, "add", "."], repo, env)
        run([GIT, "commit", "-q", "-m", "init"], repo, env)

        plain_ts, hook_ts = [], []
        for i in range(5):
            with open(os.path.join(repo, "tick.txt"), "w") as f:
                f.write(f"plain {i}\n")
            run([GIT, "add", "tick.txt"], repo, env)
            t0 = time.perf_counter()
            run([GIT, "commit", "-q", "-m", f"plain {i}"], repo, env)
            plain_ts.append((time.perf_counter() - t0) * 1000.0)
        run([BOLT, "enable", "--local"], repo, env)
        for i in range(5):
            with open(os.path.join(repo, "tick.txt"), "w") as f:
                f.write(f"hook {i}\n")
            run([GIT, "add", "tick.txt"], repo, env)
            t0 = time.perf_counter()
            run([GIT, "commit", "-q", "-m", f"hook {i}"], repo, env)
            hook_ts.append((time.perf_counter() - t0) * 1000.0)
        p_med = statistics.median(plain_ts)
        h_med = statistics.median(hook_ts)
        print(f"commit (small repo): plain={p_med:.2f} ms  with-hook={h_med:.2f} ms  (+{h_med - p_med:.2f} ms)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
