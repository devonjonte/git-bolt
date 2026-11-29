# Security

> Status: experimental, unsupported, pre-1.0. No human has audited this codebase. See [README.md](README.md).

## Reporting vulnerabilities

If you find a security issue, please open a private advisory through GitHub's security advisory form for this repository (Security tab -> Advisories -> New draft security advisory) or contact Jason Hadler directly. Because this is an unsupported experimental project, reports are handled on a best-effort basis with no guaranteed response window or fix timeline.

## Threat model

### Adversaries considered

1. A compromised Git host or mirror attempting to serve a SHA-1 collision or silently alter a blob, tree, commit, or ancestor commit in history.
2. A contributor who crafts a SHA-1 collision in a branch or pull request.

### What git-bolt stops

- Transparent default mode (`bolt.missing = ignore`) or `warn`: whenever a commit carries `bolt-*` headers, git-bolt recomputes the 256-bit BLAKE3 hashes of its tree, blobs, and parent commits and aborts the fetch on any mismatch. Even if a host compromise or SHA-1 collision occurs long after commits were written, any carrying commit already in history locks its tree and entire ancestor chain under BLAKE3 and exposes retroactive tampering immediately.
- Strict mode (`bolt.missing = error`, see [ADVANCED.md](ADVANCED.md)): in addition to the above, any incoming remote branch whose tip lacks verified `bolt-*` headers — or any incoming tag pointing to such a commit — is rejected before refs update.
- Explicit pins (`+blake3-<64-hex>` in a ref name or `--expect <64-hex>` in `git bolt check`, see [ADVANCED.md](ADVANCED.md)): any mismatch between that pinned commit ID and the verified commit chain is rejected regardless of `bolt.missing`.

### What git-bolt does NOT stop

- Stripped headers under `ignore` or `warn`: until a repository sets `bolt.missing = error`, a malicious mirror can strip `bolt-*` headers from a new branch tip and serve a headerless commit without triggering an error.
- Externally signed commits and annotated tags: commits carrying `gpgsig` or `gpgsig-sha256` headers are not modified by git-bolt hooks, so teams signing every commit with GPG or SSH receive no `bolt-*` header coverage. Annotated tags never carry `bolt-*` headers (only their target commits are checked).
- Commits created on a forge web UI or by bots without git-bolt: these carry no headers and are rejected under `bolt.missing = error`.
- Server-side enforcement: verification happens only on client machines running git-bolt. GitHub and other stock Git hosts perform no BLAKE3 checks.
- Unmigrated submodules: gitlinks without a locally checked-out, verified BLAKE3 submodule commit embed a legacy 20-byte SHA-1 commit ID (`0x01`), so a SHA-1 collision inside an unmigrated submodule is not detected.
- Compromised local host, malicious `.git/config` hooks, or compromised `git` binary.

## Hardening in Git subprocess calls

Every stock `git` command launched by git-bolt passes `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. Without these flags, a hostile repository could use `refs/replace/*` or a promisor remote to feed the verifier different objects from the ones recorded in history.

Verification builds a fresh, memory-only digest map on each invocation so an attacker cannot poison an on-disk digest cache. Metadata object reads (`tree`, `commit`, `tag`) and hook stdin are capped at 64 MiB; if an object or hook input exceeds 64 MiB, git-bolt returns an error and aborts verification rather than allocating unbounded memory.

## Hash integrity vs. author authentication

git-bolt provides collision-resistant content integrity (BLAKE3), not author signatures:

- Knowing a commit's BLAKE3 ID guarantees that nobody can substitute different files or history under that ID. It does not prove who wrote the commit.
- For post-quantum or classical author signing alongside BLAKE3 integrity, use an external signing tool (such as GPG, SSH commit signing, or [git-signet](https://github.com/servil-software-factory/git-signet)); see [ADVANCED.md](ADVANCED.md) and those tools' documentation for details.
