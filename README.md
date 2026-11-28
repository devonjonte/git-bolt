# git-bolt

git-bolt adds BLAKE3 hashes to your Git commits so a SHA-1 collision or a tampered mirror cannot quietly swap a file, directory, or parent commit for another.

It runs transparently through native Git hooks. You keep typing plain `git`. GitHub, CI runners, and teammates who have not installed git-bolt see ordinary commits and ordinary branch and tag names. Even in this transparent, frictionless default mode, git-bolt already protects your history against future compromises — and every teammate who installs it automatically verifies everyone else's commits on fetch.

Status: experimental, version 0.5.0, unsupported. Written mostly by AI agents under the direction of Jason Hadler, with no human security audit yet. Header formats and BLAKE3 context strings may still change before 1.0, which means BLAKE3 commit IDs printed by `git bolt id` today may stop matching in a future release. Do not rely on git-bolt for production repositories or high-stakes assets, and do not record its commit IDs where they must remain stable across upgrades.

## How it works on a real team: Maya, Sam, and Dana

Suppose three engineers work on a repository hosted on GitHub.

Monday — Maya installs git-bolt on her own:

```sh
git bolt enable
```

Nobody else on the team has installed it or even heard of it. Maya changes nothing about how she works: she keeps running plain `git add`, `git commit`, `git merge`, and `git push` to `main`, with ordinary branch and tag names. When she creates an unsigned commit, git-bolt quietly attaches `bolt-tree` and `bolt-parent` headers holding 256-bit BLAKE3 hashes of the commit's files, directories, and parent chain. Stock Git preserves and ignores these extra headers.

Tuesday — Sam pulls Maya's code without installing anything:

Sam runs plain `git pull`, reviews Maya's pull request on GitHub, pushes his own commits, and merges. He sees zero errors, zero warnings, and zero workflow changes.

Wednesday — Dana installs git-bolt:

```sh
git bolt enable
```

Nothing changes in the repository, yet the moment Dana runs `git fetch`, git-bolt automatically checks every commit Maya wrote since Monday — hashing every file, subtree, and parent link with BLAKE3. Sam's plain commits pass silently under the default policy (`bolt.missing = ignore`), so Dana is never blocked by teammates who have not installed git-bolt yet. When Dana pushes her own commits, Maya's next `git fetch` checks Dana's commits automatically too.

Months later — a Tuesday morning bombshell:

On an ordinary Tuesday morning, cryptographers publish a breakthrough paper announcing the first practical collision that slips straight past SHA1DC — Git's collision-detecting SHA-1 defense — without triggering a single alarm. Engineering teams everywhere scramble to answer the same sickening question: did anyone sneak a colliding file or swapped tree into our history over the past year, and how could we even tell now?

On Maya and Dana's team, nobody has to guess. Because Maya and Dana's commits have carried 256-bit BLAKE3 headers since that first Monday months ago, every file, directory, and ancestor chain anchored by their commits is already bound under BLAKE3. Running `git bolt fsck` (and every `git fetch` Dana and Maya ran along the way) immediately catches any file, tree, or parent commit swapped under a SHA1DC collision — even though the team stayed in transparent default mode the whole time, and even though Sam never had to install a thing.

And when the team decides to close the remaining gap — where an attacker controlling a mirror could strip `bolt-*` headers from brand-new commits — tightening up takes two commands:

```sh
git bolt coverage                    # see how many ref tips carry BLAKE3 headers
git bolt policy --missing warn       # warn when incoming remote refs lack headers
git bolt policy --missing error      # reject incoming remote refs lacking headers
```

Once every contributor and automation runner on the repository has installed git-bolt (and the team does not create unsigned web commits on GitHub), `bolt.missing = error` closes the remaining gap where an attacker could simply strip `bolt-*` headers from new commits in transit.

## Install

Prerequisites:

- Rust stable toolchain (edition 2024)
- Git 2.56 or newer (for native `[hook]` config entries)
- Platforms tested: macOS (Apple Silicon) and Linux (`x86_64`). Windows is untested.

Build and install from a local checkout:

```sh
cargo install --path . --locked
```

Git automatically discovers `git-bolt` on your `PATH` as `git bolt`.

## Commands

```sh
git bolt enable [--global | --local]           # install native Git hooks (default: --global)
git bolt disable [--global | --local]          # remove git-bolt hooks (default: --global)
git bolt coverage                              # count ref tips carrying BLAKE3 headers
git bolt policy --missing ignore|warn|error [--global | --local]   # default: --local
git bolt id [<rev>]                            # print canonical 64-hex BLAKE3 commit ID
git bolt check [<rev>] [--expect <64-hex>] [--no-shallow]          # verify BLAKE3 chain
git bolt fsck                                  # verify all refs in the repository
git bolt version
```

`git bolt enable` adds four `hook.bolt-*` entries (`post-commit`, `post-merge`, `post-rewrite`, and `reference-transaction`). It leaves your existing repository hooks and hook managers (Husky, pre-commit) alone. `git bolt disable` removes those four config entries; headers already written into past commits remain in history.

## What it costs and what it doesn't cover

Read these limits before using git-bolt:

- Commit and fetch latency: on Apple Silicon, `git commit` with the hook enabled took about 70 ms instead of 9 ms on a 50-commit source repo (+61 ms), and 118 ms instead of 10 ms on a 64 MiB repo (+108 ms), because git-bolt hashes the committed tree in memory without relying on an unverified on-disk digest cache. Fetching one new carrying commit added about 24 ms.
- Changed commit hash after `git commit`: `git commit` prints its summary line (with the original SHA-1 hash) before running `post-commit`. The hook then writes the carrying commit and moves `HEAD` to it. Any script that parses the hash printed by `git commit` sees the pre-hook SHA-1; `git rev-parse HEAD` immediately afterward gives the final commit.
- Operations without hooks: `git bolt enable` hooks `post-commit`, `post-merge` (for non-fast-forward local merges), and `post-rewrite` (amend and rebase). Commands that do not fire those hooks, such as `git cherry-pick`, produce plain commits without headers.
- Signed commits and annotated tags: commits that already carry a GPG, SSH, or X.509 signature (`gpgsig`) are left untouched so git-bolt does not invalidate the existing signature. Teams that sign every commit get no `bolt-*` header coverage. Annotated tags cannot carry custom headers (Git's `fsck` rejects them); under `--missing error`, git-bolt peels each incoming tag to its target commit and checks whether that commit carries headers.
- Commits created on GitHub: pull-request merges, squash merges, web edits, and bot commits carry no headers. Under `--missing error`, fetching them fails.
- Stripped headers under `ignore` and `warn`: transparent mode catches tampering against any commit that retains its `bolt-*` headers, including historical commits already anchored by later carrying commits. However, until you set `bolt.missing = error`, an attacker who controls a mirror can still strip `bolt-*` headers off a branch tip and serve a headerless commit instead.
- Client-side verification only: checks run only on machines with git-bolt installed. GitHub and other Git hosts check nothing.
- Unmigrated submodules: if a submodule is not checked out locally at commit time, its tree entry embeds its 20-byte SHA-1 commit ID, so a SHA-1 collision inside that submodule is not detected.

## Optional: digest-pinned branch and tag names

If you want a branch or tag name itself to pin a specific 64-hex BLAKE3 commit ID (for instance, in a release pipeline or CI script), append `+blake3-<64-lowercase-hex>` to the ref name (such as `refs/tags/v1.0+blake3-<64-hex>`). The `reference-transaction` hook and `git bolt check` recognize this suffix and refuse any update where the target commit's BLAKE3 ID does not match the pin. Ordinary ref names work without it.

## Documentation

- [DESIGN.md](DESIGN.md) — problem statement, why transparent adoption matters, why BLAKE3 instead of Git's SHA-256 mode, and the SHA-1-free canonical object model.
- [SPEC.md](SPEC.md) — normative byte formats, context strings, commit headers, and verification rules.
- [SECURITY.md](SECURITY.md) — threat model, what git-bolt stops, what it does not stop, and vulnerability reporting.
- [QUALITY.md](QUALITY.md) — dependencies, compiler and script checks, planted-fault controls, and what is not yet done.
- [CONTRIBUTING.md](CONTRIBUTING.md) — prerequisites, development workflow, and required checks.

## License

Dual-/multi-licensed under your choice of [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt).
