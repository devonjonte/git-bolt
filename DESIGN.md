# Design

> Status: experimental, unsupported, pre-1.0. See [README.md](README.md) for status, caveats, and stability warnings.

## Problem statement

Git identifies every blob, tree, commit, and tag by a SHA-1 hash. Practical SHA-1 collisions exist, so Git ships a collision-detecting SHA-1 implementation (SHA1DC) as a defense, while keeping 160-bit SHA-1 object IDs on disk and on the wire.

Moving an existing repository off SHA-1 has stalled for years on adoption friction. Any format switch that breaks stock `git`, GitHub, CI runners, or teammates who have not upgraded forces an all-or-nothing flag day that teams keep postponing.

git-bolt takes a smaller, immediate step: add BLAKE3 verification on top of ordinary SHA-1 Git repositories through native Git hooks, with zero visible friction for teammates who have not installed it.

## Why transparent mode is useful right away

An integrity overlay does not have to wait for 100% adoption before it starts protecting a repository.

In the Maya, Sam, and Dana workflow from [README.md](README.md):

- Maya installs `git-bolt` alone and keeps pushing ordinary commits to GitHub.
- Sam installs nothing and sees zero disruption.
- Dana installs `git-bolt` later and immediately verifies every commit Maya has already written.

Even while `bolt.missing` stays at its transparent default (`ignore`), every carrying commit Maya and Dana write locks its entire file tree and ancestor history under 256-bit BLAKE3. If an announcement lands on some future Tuesday morning that cryptographers have found a practical collision evading Git's SHA1DC defense — or if a Git host or mirror is compromised later — every file, directory, and ancestor commit already anchored by Maya and Dana's carrying commits is immediately verifiable with `git bolt fsck` and on `git fetch`.

When a team wants stronger guarantees later, the same tool scales up in two steps without changing the commit format:

1. `git bolt coverage` and `git bolt policy --missing warn` show which refs and workflows still produce plain commits.
2. `git bolt policy --missing error` rejects incoming remote branches and tags whose target commits lack verified `bolt-*` headers, closing the gap where an attacker could strip headers from new commits in transit.

## One SHA-1-free BLAKE3 identity from day one

Every commit's BLAKE3 ID is computed over a canonical, SHA-1-free, signature-free byte representation (`src/canonical.rs`, specified in [SPEC.md](SPEC.md)):

- Blobs hash their raw file bytes under `CTX_FILE`.
- Trees encode sorted entries using 32-byte BLAKE3 IDs for blobs and subtrees under `CTX_DIR`.
- Commits replace SHA-1 `tree` and `parent` headers with 64-hex BLAKE3 IDs and strip `bolt-*` and signature headers before hashing under `CTX_COMMIT`.
- Annotated tags replace their SHA-1 `object` line with a 64-hex BLAKE3 ID and detach trailing signature armor before hashing under `CTX_TAG`.

That gives three useful properties:

- Adding or removing `bolt-*` headers never changes a commit's BLAKE3 ID.
- Two commits that differ only in their signature share one BLAKE3 ID.
- Because the canonical object model contains no SHA-1 references (except unmigrated submodules), commits created today already have stable BLAKE3 identities if a team or future tool ever converts a repository to a pure-BLAKE3 store.

The experimental pure-BLAKE3 repository engine prototype lives in a separate repository rather than inside `git-bolt`, keeping `git-bolt` minimal (about 1,900 lines of shipped Rust and one direct runtime dependency) and avoiding exposing overlay users to unfinished storage experiments.

One exception exists for submodules: if a submodule is not checked out locally at commit time, its tree entry embeds its 20-byte legacy SHA-1 commit ID with a distinct tag byte (`0x01` instead of `0x02`). A SHA-1 collision inside an unmigrated submodule is therefore not detected.

## Why BLAKE3, and why not Git's SHA-256 mode?

Git already ships an `objectFormat = sha256` repository format and an interoperability design for translating between SHA-1 and SHA-256 repositories. Why build an overlay using BLAKE3 instead?

Two reasons:

1. No waiting for host support. Git's SHA-256 repositories cannot push to or pull from ordinary SHA-1 remotes (including GitHub) without bidirectional translation on both sides, which major forges have still not deployed years after the format shipped. `git-bolt` works on ordinary GitHub repositories today with stock `git`.
2. Hash speed and clean domain separation. BLAKE3 hashes several times faster than SHA-256 and SHA1DC on a single core and provides native `derive_key` context separation for blobs, trees, commits, and tags without ad hoc prefixes.

The trade-off is equally clear: `git-bolt` is an overlay, not an upstream Git format. Stock Git continues hashing objects with SHA1DC underneath, verification runs only on machines where `git-bolt` is installed, and externally signed commits (`gpgsig`) cannot receive `bolt-*` headers without invalidating their signatures.

## Compatibility constraints

- Native Git 2.56+ `[hook]` entries (`hook.bolt-*`) are used instead of `core.hooksPath`, so existing repository hooks, Husky, and pre-commit continue working undisturbed.
- Annotated tag objects are never modified, because `git -c fsck.extraHeaderEntry=error fsck` rejects custom headers on tags.
- Commits with pre-existing `gpgsig` headers are left untouched so GPG, SSH, and X.509 signatures remain valid.
- Repeating `<tree_sha1>` inside `bolt-tree blake3 <tree_sha1> <b3_tree>` lets verifiers tell a stale header (for example, from a `git commit --amend` run while the hook was disabled) apart from a tampered tree.
