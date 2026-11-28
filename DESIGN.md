# Design

> Status: experimental, unsupported, pre-1.0. See [README.md](README.md) for status, caveats, and stability warnings.

## Problem statement

Git identifies every blob, tree, commit, and tag by a SHA-1 hash. Because practical SHA-1 collisions exist, Git ships a collision-detecting SHA-1 implementation (SHA1DC) that costs roughly twice as much CPU as standard SHA-1 and still cannot eliminate the underlying 160-bit digest size.

Moving an existing repository off SHA-1 has historically failed on adoption friction. Any format switch that breaks stock `git`, GitHub, CI runners, or teammates who have not upgraded creates an all-or-nothing flag day that most teams postpone indefinitely.

git-bolt separates cryptographic protection from the format cutover:

1. Add BLAKE3 verification on top of existing SHA-1 Git repositories using native Git hooks, with no changes to branch names, tag names, or GitHub compatibility for teammates who have not installed git-bolt.
2. Give teams a way to measure coverage (`git bolt coverage`) and enforce verified headers (`bolt.missing = error`) once all contributors are running it.
3. Provide a deterministic, one-way conversion (`git bolt upgrade --b3-only`) to a pure BLAKE3 repository engine that executes no SHA-1 code, pinpoints disk or transfer corruption to the exact 64 KiB chunk, and recovers missing objects from a mirror by verified BLAKE3 ID.

git-bolt aims to stop running SHA-1, not to erase historical SHA-1 strings from commit messages or bug trackers: old 40-hex commit hashes still resolve after conversion through a static lookup table built once at cutover.

## One BLAKE3 identity from day one

The central design choice in git-bolt is that overlay mode and BLAKE3-only mode share one canonical object model (`src/canonical.rs`).

From the first commit in overlay mode, a commit's BLAKE3 ID is computed over a SHA-1-free, signature-free canonical commit whose `tree` and `parent` lines hold 64-hex BLAKE3 IDs rather than 40-hex SHA-1 IDs. Every blob, tree, commit, and annotated tag produces the exact same bytes and the exact same 32-byte BLAKE3 ID before conversion and after conversion.

That choice has four consequences:

- Adding or removing `bolt-*` headers does not change a commit's BLAKE3 ID.
- Converting a repository from overlay mode to BLAKE3-only mode preserves every commit, tree, blob, and tag ID verbatim.
- Two engineers who convert the same history independently obtain the same repository state and the same Cutover Manifest Digest.
- Signatures are stripped from the canonical commit before hashing, which means two commits that differ only in their signature share one BLAKE3 ID.

One exception exists for submodules: if a submodule is not checked out locally at commit time (or has not been migrated), its tree entry embeds its 20-byte legacy SHA-1 commit ID with a distinct tag byte (`0x01` instead of `0x02`). A SHA-1 collision inside an unmigrated submodule is therefore not detected.

## Why BLAKE3, and why not Git's SHA-256 mode?

Git already includes an `objectFormat = sha256` repository format and an interoperability design for translating between SHA-1 and SHA-256 repositories. Why build something else?

Two reasons:

1. Transition friction. Git's SHA-256 repositories cannot push to or pull from ordinary SHA-1 remotes (including GitHub) without bidirectional translation support on both sides, which major forges have still not deployed years after the format shipped. Overlay mode lets teams start checking BLAKE3 hashes on ordinary GitHub repositories immediately, without waiting for host support, and defers the incompatible format switch until a team actually chooses it.
2. Performance and chunk verification. On modern CPUs, BLAKE3 hashes several times faster than SHA-256 and SHA1DC on a single core (see [BENCHMARKS.md](BENCHMARKS.md) for measured numbers including `core.compression=0` isolation). BLAKE3 also uses a keyed/context-derived mode natively, giving clean domain separation between files, trees, commits, tags, pack chunks, indices, and logs without inventing ad hoc prefixes.

The cost of leaving Git's official SHA-256 path is equally real: git-bolt's BLAKE3-only format is incompatible with stock Git, GitHub, libgit2, and JGit today. Teams that need GitHub hosting or full Git features (`merge`, `rebase`, `diff`, SSH/HTTPS remotes) must stay in overlay mode unless or until broader tooling adopts the format.

## Rollout model

Teams adopt git-bolt in four steps, using one repository setting (`bolt.missing`) for the first three and a one-way conversion for the fourth:

1. Silent overlay (`git bolt enable`, default `bolt.missing = ignore`). Your unsigned commits carry `bolt-tree` and `bolt-parent` headers; your fetches check incoming commits that carry them; teammates without git-bolt notice nothing.
2. Visible coverage (`git bolt coverage`, `git bolt policy --missing warn`). Warnings surface commits and CI jobs that are still producing plain commits.
3. Strict enforcement (`git bolt policy --missing error`). Incoming remote branches and tags whose target commits lack verified BLAKE3 headers are rejected.
4. BLAKE3-only conversion (`git bolt upgrade --b3-only`). Reads the SHA-1 history one last time, writes the pure BLAKE3 repository, archives the legacy SHA-1 store, and runs a full `bolt fsck`.

Annotated tags never carry custom headers in overlay mode because Git's own `fsck.extraHeaderEntry` check rejects unknown headers in tag objects. Commits with existing GPG or SSH signatures (`gpgsig`) are left untouched in overlay mode so external signatures stay valid, and are copied into detached files during conversion.

## BLAKE3-only architecture (`src/b3_store/`)

All BLAKE3-only code lives under `src/b3_store/`. The landing gate runs a text check (`tools/counts.py`, detailed in [QUALITY.md](QUALITY.md)) verifying that nothing under `src/b3_store/` imports the Git subprocess module (`crate::git`), the overlay module (`crate::overlay`), or `std::process::Command`.

Each on-disk component has one narrow purpose (exact byte layouts are specified in [SPEC.md](SPEC.md)):

- Format marker (`.git/config` + empty `.git/objects/`). Setting `core.repositoryformatversion = 1` and `extensions.objectFormat = blake3` alongside an empty `.git/objects/` directory ensures stock `git` recognizes the directory as a Git repository and immediately refuses it with a clear unknown-objectFormat error instead of misreading files or saying "not a git repository."
- Object packs (`B3Pack`, `.git/bolt/packs/<pack_root>.b3pk`). Stores immutable objects in raw form today (zstd compression is planned and has a reserved codec slot, not yet implemented), followed by an object directory and a 64 KiB chunk Merkle tree.
  Why build a 64 KiB chunk Merkle tree on top of BLAKE3 instead of using Bao verified streaming directly? `B3Pack` already needs an explicit table of chunk hashes so `bolt fsck` can pinpoint damaged 64 KiB ranges inside a multi-object pack without walking every object or requiring a separate Bao outboard file. A flat array of 64 KiB BLAKE3 chunk hashes plus their binary Merkle root keeps the pack self-contained in one file with ~40 lines of code and no extra dependency.
- Working-tree index (`B3Index`, `.git/bolt/index.b3`). Caches tracked file modes, modification times, sizes, and BLAKE3 IDs behind a BLAKE3 checksum.
- Ref audit log (`.git/bolt/audit.log`). Append-only, hash-chained record of every local ref change (commit, tag, clone, fetch, push, rollback). It detects accidental corruption or partial edits to the log, and lets `bolt quarantine --rollback <ref>` recover a prior ref target. It does not stop an attacker with local write access from rewriting the entire log file unless an external system records the latest entry hash.
- Static SHA-1 map (`.git/bolt/legacy-sha1.map`). Sorted, BLAKE3-checksummed table emitted once at conversion so `bolt inspect <40-hex-sha1>` resolves historical commit hashes by binary search without running SHA-1.
- Detached signatures (`.git/bolt/witnesses/`). Keeps signatures outside commit objects so commit walks stay small regardless of signature size. During conversion, existing `gpgsig` blocks and signed-tag armor are copied here verbatim. No command in git-bolt currently creates or cryptographically verifies these files; that is left to external signing tools.
- Local wire bundle (`b3-wire`). Bundles capabilities, ref updates, a chunk-verified `B3Pack`, and detached signature files for `clone`, `fetch`, and `push` between local directories. Chunk hashes prove that received bytes match the pack root; they do not by themselves vouch for which refs a mirror should advertise. Network transports (SSH, HTTPS, and authenticated mirror/CDN distribution) are not implemented yet.

## Forensic recovery workflow

When storage corruption occurs in a BLAKE3-only repository:

1. `bolt fsck` checks every 64 KiB pack chunk, pack Merkle root, object ID, graph edge, index checksum, SHA-1 map checksum, detached signature checksum, and audit log link, printing the exact damaged pack file, chunk indices, and overlapping object IDs.
2. `bolt quarantine [--rollback <ref>]` moves damaged pack files into `.git/bolt/quarantine/` without deleting forensic evidence, and optionally restores a ref to its prior `audit.log` target.
3. `bolt repair --from <mirror-dir>` quarantines damaged packs, fetches missing objects from a clean local mirror over `b3-wire`, verifies every chunk and object ID, and runs `bolt fsck` before succeeding.

## What is built vs. planned

Built in 0.5.0:
- Overlay hooks (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`), coverage reporting, `ignore`/`warn`/`error` enforcement, and `git bolt id|check|fsck`.
- Optional `+blake3-<64-hex>` digest pinning in ref names.
- Deterministic `git bolt upgrade --b3-only` (dry-run, `--out <dir>`, and in-place with legacy archive).
- Local BLAKE3-only engine (`init`, `status`, `add`, `commit`, `tag`, `log`, `checkout`, `clone`, `fetch`, `push`, `inspect`, `fsck`, `audit-log`, `quarantine`, `repair`).

Not built yet:
- Object compression (zstd) and delta compression in `B3Pack`.
- Daily Git workflows in BLAKE3-only mode (`merge`, `branch`, `diff`, `rebase`, `.gitignore`, fast-forward enforcement on `push`).
- Network transports (SSH, HTTPS, mirror/CDN fetch).
- Multithreaded pack hashing and verification.
- Commands to attach or verify detached signatures in BLAKE3-only mode.
