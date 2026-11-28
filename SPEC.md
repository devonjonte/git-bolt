# Specification

> Status: experimental, unsupported, pre-1.0. Formats and context strings may change before 1.0. See [README.md](README.md).

## 0. Conventions

The key words MUST, MUST NOT, SHOULD, and MAY in this document are to be interpreted as in RFC 2119.

Unless stated otherwise:

- All hexadecimal encodings in commit headers, refs, and CLI inputs MUST use lowercase ASCII hex (`0`–`9`, `a`–`f`). Uppercase hex MUST be rejected.
- Line endings in text headers, canonical commits, and canonical tags are single ASCII line feeds (`0x0A`, `\n`).
- `||` denotes byte concatenation.
- `B3Id` denotes a 32-byte BLAKE3 digest.

## 1. Hash function and domain separation

Every hash in git-bolt uses BLAKE3 `derive_key` mode (`BLAKE3_derive_key(context, input)`) with a 32-byte output.

The date `2026-11-28` embedded in each context string is a fixed version label, not a release date or timestamp. Implementations MUST use these exact ASCII strings:

| Constant | Context string | Input |
|---|---|---|
| `CTX_FILE` | `"git-bolt 2026-11-28 file"` | Raw blob bytes |
| `CTX_DIR` | `"git-bolt 2026-11-28 directory"` | `CanonicalTree` bytes (§2.2) |
| `CTX_COMMIT` | `"git-bolt 2026-11-28 commit"` | `CanonicalCommit` bytes (§2.3) |
| `CTX_TAG` | `"git-bolt 2026-11-28 tag"` | `CanonicalTag` bytes (§2.4) |

## 2. Canonical object model

### 2.1 Blob (`b3_blob`)

`b3_blob = BLAKE3_derive_key(CTX_FILE, raw_blob_bytes)`

### 2.2 Tree (`CanonicalTree` and `b3_tree`)

A `CanonicalTree` is the concatenation of zero or more sorted entries.

Entry validation rules:

- Mode: ASCII octal digits (`'0'`–`'7'`) representing a valid 32-bit unsigned integer. Leading `'0'` digits from stock Git trees MUST be stripped (for example, `040000` becomes `40000`). Standard Git tree modes are `40000` (directory), `100644` (regular file), `100755` (executable file), `120000` (symbolic link), and `160000` (gitlink / submodule).
- Name: MUST be non-empty, MUST NOT be `.` or `..`, and MUST NOT contain `/` (`0x2F`) or NUL (`0x00`).
- Sorting and uniqueness: entries MUST be strictly ascending under Git's tree sort order (raw byte comparison where directory entries with mode `40000` sort as if suffixed with `'/'`). Duplicate names MUST be rejected.
- Maximum recursion depth while traversing trees MUST be bounded at `4096`; cycles or deeper trees MUST be rejected.

Each encoded entry has the form:

- Blob (`mode != 40000` and `mode != 160000`):
  `mode_ascii || 0x20 || name_bytes || 0x00 || b3_blob[32]`
- Directory (`mode == 40000`):
  `mode_ascii || 0x20 || name_bytes || 0x00 || b3_tree[32]`
- Gitlink (`mode == 160000`), carrying a 1-byte tag before the target ID:
  - Unmigrated legacy submodule: `160000 || 0x20 || name_bytes || 0x00 || 0x01 || sha1[20]`
  - Resolved BLAKE3 submodule: `160000 || 0x20 || name_bytes || 0x00 || 0x02 || b3_commit[32]`

How a verifier selects `0x01` vs. `0x02`: when computing the tree digest of a carrying commit, if the commit includes a `bolt-gitlink blake3 <sub_sha1> <sub_b3>` header matching the gitlink's 20-byte `<sub_sha1>`, the verifier MUST encode that entry with tag `0x02 || sub_b3`. Otherwise (including for all plain commits), the verifier MUST encode it with tag `0x01 || sub_sha1`.

`b3_tree = BLAKE3_derive_key(CTX_DIR, canonical_tree_bytes)`

### 2.3 Commit (`CanonicalCommit` and `b3_commit`)

A raw Git commit splits at the first `\n\n` into `header_bytes` and optional `body_bytes` (everything after `\n\n`). If `\n\n` is absent, `header_bytes` is the entire object and `body_bytes` is absent.

A `CanonicalCommit` is constructed from `(b3_tree, ordered parent b3_commit list, raw_commit)` as follows:

1. Emit `tree <64-hex b3_tree>\n`.
2. For each parent in commit parent order, emit `parent <64-hex b3_parent>\n`.
3. Scan `header_bytes` line by line (split on `\n`). Strip every header whose name (including its trailing space) is one of:
   - `tree `
   - `parent `
   - `bolt-tree `
   - `bolt-parent `
   - `bolt-gitlink `
   - `signet-tree ` and `signet-parent ` (headers written by the sibling `git-signet` tool)
   - `gpgsig ` and `gpgsig-sha256 `
   Along with each stripped header, strip all immediately following continuation lines beginning with ASCII space (`0x20`).
4. Copy every remaining header line (such as `author`, `committer`, `encoding`, `mergetag`, and any other custom headers) and its continuation lines unchanged, each followed by `\n`. Note: `mergetag` headers are not stripped; if a commit embeds a signed SHA-1 merge tag, that raw `mergetag` block remains part of the canonical commit bytes.
5. Body and trailing newline:
   - If `body_bytes` is present (including empty `body_bytes = ""`), emit `\n` followed by `body_bytes` verbatim (preserving whether `body_bytes` ends with `\n` or not).
   - If `body_bytes` is absent and at least one header line or parent line was emitted, strip the single trailing `\n`.

`b3_commit = BLAKE3_derive_key(CTX_COMMIT, canonical_commit_bytes)`

### 2.4 Annotated tag (`CanonicalTag` and `b3_tag`)

Before canonicalizing a raw stock Git annotated tag, any trailing signature armor in `body_bytes` is split off at the first line beginning with one of these three exact ASCII prefixes:

- `-----BEGIN PGP SIGNATURE-----`
- `-----BEGIN SSH SIGNATURE-----`
- `-----BEGIN SIGNED MESSAGE-----`

The prefix and all bytes following it are detached (not hashed into `b3_tag`).

A `CanonicalTag` is constructed from `(target_b3, raw_tag_without_sig)` as follows:

1. Emit `object <64-hex target_b3>\n`, where `target_b3` is the canonical BLAKE3 ID of the target object (`b3_commit`, `b3_tree`, `b3_blob`, or nested `b3_tag`).
2. Scan `header_bytes` line by line. Exactly one `object ` line MUST be present and is omitted (replaced by step 1); duplicate or missing `object ` lines MUST be rejected. Copy all other header lines (`type `, `tag `, `tagger `, etc.) verbatim, each followed by `\n`.
3. If `body_bytes` is present, emit `\n` followed by `body_bytes` (with any trailing signature already removed). If `body_bytes` is absent, strip the single trailing `\n`.

`b3_tag = BLAKE3_derive_key(CTX_TAG, canonical_tag_bytes)`

## 3. Overlay headers and verification

### 3.1 Commit headers

A commit in a stock SHA-1 Git repository is classified by its `bolt-*` headers:

- Plain commit: contains no `bolt-tree blake3 ...`, `bolt-parent blake3 ...`, or `bolt-gitlink blake3 ...` headers.
- Carrying commit: contains exactly one `bolt-tree blake3 <40-hex tree_sha1> <64-hex b3_tree>` whose `<tree_sha1>` equals the commit's `tree` line, one `bolt-parent blake3 <64-hex b3_parent>` line per `parent` line (in parent order), and zero or more `bolt-gitlink blake3 <40-hex sub_sha1> <64-hex sub_b3>` lines (conflicting duplicate entries for the same `<sub_sha1>` MUST be rejected).
- Stale commit: contains one `bolt-tree blake3 <tree_sha1> <b3_tree>` whose `<tree_sha1>` does NOT equal the commit's `tree` line. Repeating `<tree_sha1>` lets verifiers distinguish a commit amended without the hook active (treated as plain) from a corrupted tree.

The literal token `blake3` reserves room for future hash algorithms; headers for unknown algorithms are ignored during parsing. Any `bolt-parent` or `bolt-gitlink` header without a `bolt-tree` header, duplicate `bolt-tree blake3` headers, or mismatched `bolt-parent` count MUST be rejected.

When inserting headers into a new local commit, git-bolt places them immediately after the `committer ` header (or at the end of headers if `committer ` is absent). Commits carrying a `gpgsig` header are left untouched. Annotated tag objects are never modified.

### 3.2 Chain verification algorithm

Starting from a target commit `tip` (peeling up to 64 annotated tag layers, validating each tag's declared target type, and rejecting cycles):

1. Maintain a fresh, memory-only memoization map for blobs, plain trees, and commits for the duration of the operation.
2. Perform a breadth-first walk from `tip`:
   - For a carrying commit:
     a. Compute `actual_tree` from the commit's `tree` object using the commit's `bolt-gitlink` map. If `actual_tree != expected_tree`, fail.
     b. Compute and memoize `b3_commit` using `expected_tree` and `expected_parents`.
     c. If `allow_shallow` is true and the commit's SHA-1 appears in `.git/shallow`, stop walking its parents (recording that a shallow graft was reached).
     d. Otherwise, for each `(parent_sha1, expected_parent_b3)` pair, compute `actual_parent_b3` (which walks any plain ancestor history once if the parent is not carrying) and fail if `actual_parent_b3 != expected_parent_b3`. Enqueue `parent_sha1` if not yet visited.
   - For a plain or stale commit: unless stopped at a permitted shallow graft, enqueue all `parent` commits to check whether any carrying commits exist deeper in history.
3. If an expected BLAKE3 tip digest was supplied (via `--expect` or a refname pin), compute `tip`'s `b3_commit` if not yet memoized and fail if it differs.

### 3.3 `reference-transaction` hook and `bolt.missing` policy

In the `prepared` phase, Git passes lines of the form `<old_sha1> <new_sha1|ref:target> <refname>` separated by exact ASCII spaces (`0x20`) on stdin (capped at 64 MiB). Malformed lines MUST fail the transaction.

Read `bolt.missing` from repository config (default `ignore`; valid values: `ignore`, `warn`, `error`; any other value fails). For each update whose target is a non-zero object ID:

1. Extract any optional digest pin from `<refname>` (§4).
2. Define a local branch ref as `HEAD` or `refs/heads/*` in a non-bare repository. If the ref is a local branch with no digest pin and `bolt.missing == ignore`, skip verification so local commits do not re-walk history unnecessarily.
3. Peel the target object to a commit (ignoring non-commit targets unless a digest pin is present, which MUST fail).
4. Run chain verification (§3.2) with `allow_shallow = true`.
5. If the peeled tip commit is not a carrying commit and the ref is NOT a local branch (that is, any remote-tracking ref `refs/remotes/*`, tag `refs/tags/*`, or any ref in a bare repository):
   - `ignore`: allow.
   - `warn`: print a warning to stderr and allow.
   - `error`: abort the transaction.

## 4. Optional digest-pinned ref names

To parse an optional commit pin from a ref name:

1. Split the ref name on `'/'` into path segments, and split each segment on `'.'` or `'+'` into tokens.
2. For any token starting with `"blake3-"`, let `payload` be the remainder:
   - If `payload` is exactly 64 ASCII hex characters, decode it strictly as lowercase hex (rejecting uppercase). If multiple pins appear in the same ref name and disagree, reject.
   - Otherwise, if `payload` has length `>= 40` (chosen to catch truncated or mistyped SHA-1/SHA-256/BLAKE3 hashes while allowing short human labels like `blake3-v2`) or contains any of `'~'`, `'^'`, `'@'`, `':'`, reject as a malformed pin.
3. If a valid pin was found and the ref string contains `'^'`, `'~'`, or `".."`, reject as an ambiguous revision walk.

When enforced on an annotated tag ref (such as `refs/tags/v1.0+blake3-<64-hex>`), the pin binds the peeled target commit's `b3_commit` ID, not the tag object's `b3_tag` ID.
