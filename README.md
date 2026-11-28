# git-bolt

git-bolt adds BLAKE3 hashes to Git commits so a SHA-1 collision or a tampered mirror cannot quietly swap a file, directory, or parent commit for another.

It works in two modes:

1. Overlay mode (hooks on stock Git). You keep running plain `git`. GitHub and teammates who have not installed git-bolt see ordinary commits and ordinary branch and tag names. Every teammate who does install git-bolt adds BLAKE3 headers to their new commits and verifies incoming commits on fetch.
2. BLAKE3-only mode (a converted repository operated with the `bolt` command). Once a team is ready to leave SHA-1 behind, `git bolt upgrade --b3-only` converts the repository into a BLAKE3-only store that runs no SHA-1 code and ran 1.5–18× faster than stock Git in our local measurements. The conversion is one-way, and today it leaves the Git ecosystem behind: stock `git`, GitHub, IDEs, and Git libraries refuse to open a converted repository, and `bolt` currently syncs only with other local directories.

Status: experimental, version 0.5.0, unsupported. Written mostly by AI agents under the direction of Jason Hadler, with no human security audit yet. On-disk formats and BLAKE3 context strings may still change before 1.0, which means BLAKE3 commit IDs printed by `git bolt id` today may stop matching in a future release. Do not rely on git-bolt for production repositories or high-stakes assets, and do not record its commit IDs where they must remain stable across upgrades.

## Install

Prerequisites:

- Rust stable toolchain (edition 2024)
- Git 2.56 or newer (for native config hooks in overlay mode; `bolt` in BLAKE3-only mode does not call `git`)
- Platforms tested: macOS (Apple Silicon) and Linux (`x86_64`). Windows is untested.

Build and install from a local checkout:

```sh
cargo install --path . --locked
```

This installs the `git-bolt` binary (which Git discovers automatically as `git bolt`). To use the shorter `bolt` name in BLAKE3-only repositories, symlink `bolt` to `git-bolt` on your `PATH`:

```sh
ln -sf "$(which git-bolt)" "$(dirname "$(which git-bolt)")/bolt"
```

## Using git-bolt on a team

### 1. Start in overlay mode (no disruption to teammates)

Install hooks globally (the default when neither `--global` nor `--local` is passed):

```sh
git bolt enable
```

This adds four `hook.bolt-*` entries to your Git configuration (`post-commit`, `post-merge`, `post-rewrite`, and `reference-transaction`). It leaves your existing repository hooks and hook managers (Husky, pre-commit) untouched.

Keep working with plain `git add`, `git commit`, `git merge`, `git push`, and `git pull`. When you create an unsigned commit, git-bolt appends `bolt-tree` and `bolt-parent` headers containing BLAKE3 hashes computed over a SHA-1-free canonical form of the commit and its tree. Stock Git preserves and ignores these extra headers (they are visible in `git cat-file -p` or `git log --format=raw`).

Whenever you fetch, git-bolt checks every incoming commit that carries `bolt-*` headers and refuses the fetch if any file, directory, or ancestor disagrees with its BLAKE3 hash. Commits from teammates who have not installed git-bolt pass silently under the default policy (`bolt.missing = ignore`). Each teammate who installs git-bolt begins checking everyone else's commits.

To stop using overlay mode at any time:

```sh
git bolt disable        # removes global hook.bolt-* config entries
git bolt disable --local
```

Disabling the hooks stops adding headers to future commits; headers already written into past commits remain in history.

### 2. Track coverage and tighten enforcement

Check how many ref tips in a repository carry BLAKE3 headers:

```sh
git bolt coverage
```

When you want visibility on commits arriving without headers, switch the local repository policy to `warn`:

```sh
git bolt policy --missing warn
```

Once every person and automation system that pushes to the repository runs git-bolt (and you do not create commits on GitHub's web interface), you can require verified headers on all incoming remote branches and tags:

```sh
git bolt policy --missing error
```

Under `--missing error`, fetching a remote branch whose tip lacks verified `bolt-*` headers — or a tag pointing to such a commit — fails before updating any ref.

You can also inspect or audit any revision manually:

```sh
git bolt id HEAD                           # print canonical 64-hex BLAKE3 commit ID
git bolt check origin/main --no-shallow    # verify chain without accepting shallow grafts
git bolt fsck                              # verify all refs in the repository
```

### 3. Convert to a BLAKE3-only repository

Preview the conversion without modifying the repository:

```sh
git bolt upgrade --b3-only --dry-run
```

This verifies the existing history and prints a deterministic 64-hex manifest digest. Two teammates who run the dry run on the same history will see the same digest.

Run the conversion into a new directory (leaving the original Git repository untouched) or in place:

```sh
git bolt upgrade --b3-only --out ../my-repo-b3   # safer: keeps original Git repo intact
git bolt upgrade --b3-only                       # in place: archives old SHA-1 files in .git/bolt/legacy-sha1-archive/
```

Every commit keeps the exact same 64-hex BLAKE3 ID it had in overlay mode. Historical 40-hex SHA-1 commit IDs remain resolvable via `bolt inspect <40-hex-sha1>` through a static lookup table generated during conversion, with no SHA-1 code left in the repository engine.

In-place conversion writes `extensions.objectFormat = blake3` into `.git/config`, so stock `git` immediately refuses to open the directory rather than reading or overwriting it. There is no `downgrade` command; if you convert in place and later need the pre-conversion Git state, `.git/bolt/legacy-sha1-archive/` holds the original `.git/{objects,index,packed-refs,refs}` snapshot taken at cutover.

In a converted repository, use `bolt`:

```sh
bolt status
bolt add src/main.rs
bolt commit -m "Refactor parser"
bolt tag v1.0 -m "Release 1.0"
bolt log -n 20
bolt checkout HEAD
bolt clone ../my-repo-b3 ../my-clone
bolt fetch ../my-repo-b3
bolt push ../my-repo-b3 main
bolt fsck                                  # verifies every 64 KiB chunk, object, ref, index, and log
bolt inspect <ref|64-hex-b3|40-hex-sha1>
bolt audit-log                             # verifies hash-chained local ref history
bolt quarantine --rollback main            # isolates damaged packs; rolls back ref using audit.log
bolt repair --from ../clean-mirror         # replaces missing or damaged objects from a clean mirror
```

## What it costs and what it doesn't cover

Read these limits before trying git-bolt:

- Overlay commit latency: in our measurements on Apple Silicon, `git commit` with the hook enabled took 70 ms instead of 9 ms on a 50-commit source repository (+61 ms), and 118 ms instead of 10 ms on a 64 MiB repository (+108 ms), because the hook re-hashes the committed tree in memory without an on-disk cache. Fetching one new commit added 24 ms.
- Changed commit hash after `git commit`: `git commit` prints its summary line (with the original SHA-1 hash) before running `post-commit`. The hook then writes a new commit carrying the `bolt-*` headers and moves `HEAD` to it. Any script that parses the hash printed by `git commit` gets the pre-hook commit; `git rev-parse HEAD` immediately afterward gives the final commit.
- Operations without hooks: `git bolt enable` hooks `post-commit`, `post-merge` (for non-fast-forward local merges), and `post-rewrite` (amend and rebase). Commands that do not fire those hooks, such as `git cherry-pick`, produce plain commits without headers.
- Signed commits and annotated tags: commits that already carry a GPG, SSH, or X.509 signature (`gpgsig`) are left untouched so git-bolt does not invalidate the existing signature. Teams that sign every commit get no header protection in overlay mode. Annotated tags cannot carry custom headers (Git's `fsck` rejects them); under `--missing error`, git-bolt checks whether the commit a tag points to carries headers.
- Commits created on GitHub: pull-request merges, squash merges, web edits, and bot commits carry no headers. Under `--missing error`, fetching them fails.
- Stripped headers under `ignore` and `warn`: until you set `bolt.missing = error`, an attacker who controls a mirror can serve commits with `bolt-*` headers removed and pass the hook.
- Client-side verification only: checks run only on machines with git-bolt installed. GitHub and other Git hosts check nothing.
- Unmigrated submodules: if a submodule is not checked out locally at commit time (or has not been migrated), its tree entry records its legacy SHA-1 commit ID, so a SHA-1 collision inside that submodule is not detected.
- BLAKE3-only mode is an early prototype, not a full Git replacement: there is no `merge`, `branch`, `diff`, `rebase`, `.gitignore`, or network transport (SSH/HTTPS) yet. `clone`, `fetch`, and `push` operate on local directories only, and `push` overwrites the destination ref without a fast-forward check. Existing GPG/SSH signatures are copied into detached files during conversion, but nothing verifies them, and new commits in a converted repository cannot be signed yet.
- Disk space in BLAKE3-only mode: objects are currently stored uncompressed without delta compression. On our 50-commit source-code benchmark, `.git` grew from 0.08 MiB (stock Git) to 0.36 MiB (4.5× larger). On incompressible binary data, sizes are essentially identical.

## Benchmark summary

Measured on Apple M6 (macOS arm64, `git 2.56.1` vs. `git-bolt 0.5.0` in BLAKE3-only mode; medians across interleaved warm-cache runs; reproduce with `python3 tools/bench.py`). To separate hashing speed from Git's zlib compression, we also measured stock Git with `core.compression=0` and `pack.compression=0`.

| Workload and operation | Stock Git | Stock Git (no zlib) | `bolt` (BLAKE3-only) | vs. Git | vs. no-zlib Git |
|---|---:|---:|---:|---:|---:|
| Small source repo (50 commits) — `status` | 3.98 ms | 4.10 ms | 2.01 ms | 1.98× | 2.04× |
| Small source repo — `fsck --full` | 14.17 ms | 13.81 ms | 4.30 ms | 3.30× | 3.21× |
| Small source repo — `clone` (`file://`) | 26.04 ms | 26.77 ms | 7.70 ms | 3.38× | 3.48× |
| 64 MiB mixed repo (1,032 files) — `init+add+commit` | 1,220.83 ms | 512.55 ms | 71.87 ms | 16.99× | 7.13× |
| 64 MiB mixed repo — `status` (clean, 1,032 files) | 4.67 ms | 4.76 ms | 5.03 ms | 0.93× | 0.95× |
| 64 MiB mixed repo — `fsck --full` | 192.43 ms | 192.23 ms | 31.88 ms | 6.04× | 6.03× |
| 128 MiB binary assets — `init+add+commit` | 1,891.18 ms | 460.85 ms | 103.32 ms | 18.30× | 4.46× |
| 128 MiB binary assets — `fsck --full` | 367.77 ms | 367.43 ms | 57.80 ms | 6.36× | 6.36× |
| 128 MiB binary assets — `clone` (`file://`) | 446.01 ms | 443.24 ms | 159.46 ms | 2.80× | 2.78× |
| 300-commit history — `log -n 300` | 4.60 ms | — | 2.58 ms | 1.79× | — |

On the small source repo, the converted `.git` directory is 4.5× larger (0.36 MiB vs. 0.08 MiB) because `bolt` does not compress or delta-encode objects yet. Nothing has been measured at monorepo scale (gigabytes or hundreds of thousands of commits). Full numbers, spreads, disk sizes, conversion times, and overlay-mode costs are in [BENCHMARKS.md](BENCHMARKS.md).

## Optional: digest-pinned branch and tag names

If you want a branch or tag name itself to pin a specific 64-hex BLAKE3 commit ID (for instance, in a release pipeline or CI script), append `+blake3-<64-lowercase-hex>` to the ref name (such as `refs/tags/v1.0+blake3-<64-hex>`). Both overlay mode (`reference-transaction` and `git bolt check`) and BLAKE3-only mode (`bolt tag` and `bolt fsck`) recognize this suffix and refuse any update where the target commit's BLAKE3 ID does not match the pin. Ordinary ref names work without it.

## Documentation

- [DESIGN.md](DESIGN.md) — problem statement, trade-offs, why BLAKE3 instead of Git's SHA-256 mode, and how the two modes fit together.
- [SPEC.md](SPEC.md) — normative byte formats, context strings, verification rules, and wire framing.
- [BENCHMARKS.md](BENCHMARKS.md) — full measurements, methodology, disk-size costs, and overlay-mode overhead.
- [SECURITY.md](SECURITY.md) — threat model, what each mode prevents, what it does not prevent, and vulnerability reporting.
- [QUALITY.md](QUALITY.md) — dependencies, compiler and script checks, planted-fault controls, and what is not yet done.
- [CONTRIBUTING.md](CONTRIBUTING.md) — prerequisites, development workflow, and required checks.

## License

Dual-/multi-licensed under your choice of [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt).
