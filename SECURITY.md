# Security

> Status: experimental, unsupported, pre-1.0. No human has audited this codebase. See [README.md](README.md).

## Reporting vulnerabilities

If you find a security issue, please open a private advisory through GitHub's security advisory form for this repository (under the repository's Security tab -> Advisories -> New draft security advisory) or contact Jason Hadler directly. Because this is an unsupported experimental project, reports are handled on a best-effort basis with no guaranteed response window or fix timeline.

## Threat model

### Adversaries considered

1. A compromised Git host or mirror attempting to serve a SHA-1 collision or silently alter a blob, tree, commit, or ancestor history.
2. A contributor who crafts a SHA-1 collision in a branch or pull request.
3. Local disk corruption (bit rot, partial writes) or a tampering event in a BLAKE3-only repository.

### What overlay mode stops

- With `bolt.missing = ignore` (default) or `warn`: if an incoming commit carries `bolt-*` headers, git-bolt recomputes the BLAKE3 hashes of its tree, blobs, and parent commits and aborts the fetch on any mismatch.
- With `bolt.missing = error`: in addition to the above, any incoming remote branch whose tip lacks verified `bolt-*` headers — or any incoming tag pointing to such a commit — is rejected before refs update.
- If a ref name includes `+blake3-<64-hex>` (or you pass `--expect <64-hex>` to `git bolt check`), any mismatch between that pinned commit ID and the verified commit chain is rejected regardless of `bolt.missing`.

### What BLAKE3-only mode stops

- Eliminates live SHA-1 hashing entirely: all blobs, trees, commits, tags, pack chunks, indices, audit log entries, detached signature records, and wire transfers are authenticated with BLAKE3.
- `bolt fsck` detects single-bit corruption in any `B3Pack`, `B3Index`, `legacy-sha1.map`, detached signature file, or `audit.log` entry, and pinpoints the exact damaged 64 KiB chunk(s) and overlapping object ID(s).
- `bolt clone`, `bolt fetch`, `bolt push`, and `bolt repair` verify every 64 KiB chunk and the pack Merkle root before installing received packs or updating refs.

### What git-bolt does NOT stop

- Stripped headers under `ignore` or `warn`: until a repository enforces `bolt.missing = error`, a malicious mirror can simply strip `bolt-*` headers from commits and pass the hook silently.
- Externally signed commits and annotated tags in overlay mode: commits carrying `gpgsig` headers are not modified by git-bolt hooks, so teams signing every commit with GPG or SSH receive no `bolt-*` header coverage in overlay mode. Annotated tags never carry `bolt-*` headers (only their target commits are checked).
- Commits created on a forge web UI or by bots without git-bolt: these carry no headers and are rejected under `bolt.missing = error`.
- Server-side enforcement: verification happens only on client machines running git-bolt. GitHub and other stock Git hosts perform no BLAKE3 checks.
- Unmigrated submodules: gitlinks without a resolved BLAKE3 target embed a legacy 20-byte SHA-1 commit ID (`0x01`), so a SHA-1 collision inside an unmigrated submodule is not detected.
- Forging the entire local `audit.log`: an attacker with local write access to `.git/bolt/audit.log` can rewrite the whole file and recompute its hash chain from line 1. The chain detects accidental damage or mid-file edits, and detects full rewrites only if an external system records a prior entry hash.
- Malicious mirror ref selection: `b3-wire` chunk hashes prove that received bytes match a pack's `pack_root`, not that the mirror advertised the legitimate branch tip or prevented rollback. Pinning a commit ID or verifying an external signature is still required to authenticate which commit a branch should point to.
- Compromised local host, malicious `.git/config` hooks, or compromised `git` binary.

## Hardening in overlay Git calls

Every stock `git` command launched by git-bolt in overlay mode sets `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. Without these flags, a hostile repository could use `refs/replace/*` or a promisor remote to feed the verifier different objects from the ones recorded in history.

Overlay verification builds a fresh, memory-only digest map on each invocation so an attacker cannot poison an on-disk digest cache. Metadata object reads (`tree`, `commit`, `tag`) and hook stdin are capped at 64 MiB; if an object or hook input exceeds 64 MiB, git-bolt returns an error and aborts verification rather than allocating unbounded memory.

## Hash integrity vs. author authentication

git-bolt provides collision-resistant content integrity (BLAKE3), not author signatures:

- Knowing a commit's BLAKE3 ID guarantees that nobody can substitute different files or history under that ID. It does not prove who wrote the commit.
- During `git bolt upgrade --b3-only`, any existing GPG or SSH signatures (`gpgsig` commit headers or trailing tag armor) are copied verbatim into `.git/bolt/witnesses/` as `GPGSIG01` records. Those preserved bytes still sign the old SHA-1 commit or tag serialization; git-bolt does not verify them, and stock `gpg`/`git verify-commit` cannot verify them directly against the converted BLAKE3 commit object.
- New commits created with `bolt commit` in BLAKE3-only mode cannot be signed by git-bolt today. External signing tools (such as [git-signet](https://github.com/jasonhadler25/git-signet), GPG, or SSH) can store detached signatures alongside commits using the `BOLTWIT1` format documented in [SPEC.md](SPEC.md); see those tools' documentation for signing and verification.
