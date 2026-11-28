# Specification

> Status: experimental, unsupported, pre-1.0. Formats and context strings may change before 1.0. See [README.md](README.md).

## 0. Conventions

The key words MUST, MUST NOT, SHOULD, and MAY in this document are to be interpreted as in RFC 2119.

Unless stated otherwise:

- All multi-byte integers are unsigned and little-endian (`u32`, `u64`).
- All hexadecimal encodings in commit headers, tag objects, refs, audit logs, and CLI inputs MUST use lowercase ASCII hex (`0`–`9`, `a`–`f`). Uppercase hex MUST be rejected.
- Line endings in text headers, canonical commits, canonical tags, and `audit.log` are single ASCII line feeds (`0x0A`, `\n`).
- `||` denotes byte concatenation.
- `B3Id` denotes a 32-byte BLAKE3 digest. `ZERO_B3` denotes 32 zero bytes (`0x00 * 32`).

## 1. Hash function and domain separation

Every hash in git-bolt uses BLAKE3 `derive_key` mode (`BLAKE3_derive_key(context, input)`) with a 32-byte output.

The date `2026-11-28` embedded in each context string is a fixed version label, not a release date or timestamp. Implementations MUST use these exact ASCII strings:

| Constant | Context string | Input |
|---|---|---|
| `CTX_FILE` | `"git-bolt 2026-11-28 file"` | Raw blob bytes |
| `CTX_DIR` | `"git-bolt 2026-11-28 directory"` | `CanonicalTree` bytes (§2.2) |
| `CTX_COMMIT` | `"git-bolt 2026-11-28 commit"` | `CanonicalCommit` bytes (§2.3) |
| `CTX_TAG` | `"git-bolt 2026-11-28 tag"` | `CanonicalTag` bytes (§2.4) |
| `CTX_PACK_CHUNK` | `"git-bolt 2026-11-28 pack-chunk"` | `chunk_index_le64 \|\| chunk_bytes` |
| `CTX_PACK_ROOT` | `"git-bolt 2026-11-28 pack-root"` | Merkle node payload (§4.2) |
| `CTX_INDEX` | `"git-bolt 2026-11-28 index"` | `B3Index` body (§4.3) |
| `CTX_AUDIT` | `"git-bolt 2026-11-28 audit-log"` | `audit.log` record payload (§4.4) |
| `CTX_MANIFEST` | `"git-bolt 2026-11-28 manifest"` | Cutover manifest payload (§4.8) |
| `CTX_LEGACY_MAP` | `"git-bolt 2026-11-28 legacy-map"` | `legacy-sha1.map` body (§4.5) |
| `CTX_WITNESS` | `"git-bolt 2026-11-28 witness"` | Detached signature body (§4.6) |

Object kind tags (`B3Kind`, 1 byte) used in binary formats: `1` = blob, `2` = tree, `3` = commit, `4` = tag. Any other value MUST be rejected.

## 2. Canonical object model

Overlay mode and BLAKE3-only mode use the exact same canonical object encodings so that every object ID (`b3_blob`, `b3_tree`, `b3_commit`, `b3_tag`) is identical before and after conversion.

### 2.1 Blob (`b3_blob`)

`b3_blob = BLAKE3_derive_key(CTX_FILE, raw_blob_bytes)`

### 2.2 Tree (`CanonicalTree` and `b3_tree`)

A `CanonicalTree` is the concatenation of zero or more sorted entries.

Entry validation rules:

- Mode: ASCII octal digits (`'0'`–`'7'`) representing a valid 32-bit unsigned integer.
  - When reading a stock Git input tree in overlay mode or during conversion, leading `'0'` digits MUST be stripped (for example, `040000` becomes `40000`).
  - When parsing a stored `CanonicalTree` in BLAKE3-only mode, any leading `'0'` (other than the single-digit mode `"0"`) MUST be rejected.
  - Standard Git tree modes are `40000` (directory), `100644` (regular file), `100755` (executable file), `120000` (symbolic link), and `160000` (gitlink / submodule).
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

How a verifier selects `0x01` vs. `0x02` in overlay mode: when computing the tree digest of a carrying commit, if the commit includes a `bolt-gitlink blake3 <sub_sha1> <sub_b3>` header matching the gitlink's 20-byte `<sub_sha1>`, the verifier MUST encode that entry with tag `0x02 || sub_b3`. Otherwise (including for all plain commits), the verifier MUST encode it with tag `0x01 || sub_sha1`.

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

When parsing a stored `CanonicalCommit` in BLAKE3-only mode, the first line MUST be `tree <64-hex>`, followed by zero or more contiguous `parent <64-hex>` lines, and MUST NOT contain duplicate `tree` headers, non-contiguous `parent` headers, or any stripped header listed in step 3.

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

When parsing a stored `CanonicalTag` in BLAKE3-only mode, `object <64-hex>`, `type <blob|tree|commit|tag>`, and `tag <utf8-name>` MUST each appear exactly once.

`b3_tag = BLAKE3_derive_key(CTX_TAG, canonical_tag_bytes)`

## 3. Overlay mode (hooks on stock Git)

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
     d. Otherwise, for each `(parent_sha1, expected_parent_b3)` pair, compute `actual_parent_b3` (which recursively walks any plain ancestor history once if the parent is not carrying) and fail if `actual_parent_b3 != expected_parent_b3`. Enqueue `parent_sha1` if not yet visited.
   - For a plain or stale commit: unless stopped at a permitted shallow graft, enqueue all `parent` commits to check whether any carrying commits exist deeper in history.
3. If an expected BLAKE3 tip digest was supplied (via `--expect` or a refname pin), compute `tip`'s `b3_commit` if not yet memoized and fail if it differs.

### 3.3 `reference-transaction` hook and `bolt.missing` policy

In the `prepared` phase, Git passes lines of the form `<old_sha1> <new_sha1|ref:target> <refname>` separated by exact ASCII spaces (`0x20`) on stdin (capped at 64 MiB). Malformed lines MUST fail the transaction.

Read `bolt.missing` from repository config (default `ignore`; valid values: `ignore`, `warn`, `error`; any other value fails). For each update whose target is a non-zero object ID:

1. Extract any optional digest pin from `<refname>` (§5).
2. Define a local branch ref as `HEAD` or `refs/heads/*` in a non-bare repository. If the ref is a local branch with no digest pin and `bolt.missing == ignore`, skip verification so local commits do not re-walk history unnecessarily.
3. Peel the target object to a commit (ignoring non-commit targets unless a digest pin is present, which MUST fail).
4. Run chain verification (§3.2) with `allow_shallow = true`.
5. If the peeled tip commit is not a carrying commit and the ref is NOT a local branch (that is, any remote-tracking ref `refs/remotes/*`, tag `refs/tags/*`, or any ref in a bare repository):
   - `ignore`: allow.
   - `warn`: print a warning to stderr and allow.
   - `error`: abort the transaction.

## 4. BLAKE3-only repository formats (`src/b3_store/`)

### 4.1 Repository layout

A BLAKE3-only repository uses the following files inside `.git/`:

- `.git/config`: sets `[core] repositoryformatversion = 1` and `[extensions] objectFormat = blake3`.
- `.git/objects/`: empty marker directory so stock `git` recognizes `.git` and fails with an unknown `objectFormat` error.
- `.git/HEAD` and `.git/refs/**`: plain text files containing `ref: refs/heads/<name>\n` or `<64-hex b3_id>\n`. Ref names MUST begin with `refs/`, MUST NOT contain `..` or `\`, and MUST NOT end with `/`.
- `.git/bolt/packs/<64-hex pack_root>.b3pk`: immutable `B3Pack` v1 files.
- `.git/bolt/index.b3`: `B3Index` v1 working-tree index.
- `.git/bolt/audit.log`: hash-chained local ref audit log.
- `.git/bolt/legacy-sha1.map`: static SHA-1-to-BLAKE3 commit lookup table emitted at conversion.
- `.git/bolt/witnesses/<64-hex target_id>/<64-hex record_id>.wit`: detached signature records.
- `.git/bolt/quarantine/`: packs moved aside by `bolt quarantine` or `bolt repair`.

### 4.2 `B3Pack` v1 (`BOLTPK01` / `BOLTEND1`)

Binary layout:

1. Header (24 bytes):
   `magic[8] = "BOLTPK01"` | `chunk_size: u32 = 65536` | `entry_count: u32` | `dir_offset: u64`
2. Payloads: concatenated raw object bytes for each unique entry (from offset `24` to `dir_offset`).
3. Object directory (`entry_count * 58` bytes, from `dir_offset` to `trailer_offset`):
   Each entry is `kind: u8` | `codec: u8` | `id: [u8; 32]` | `offset: u64` | `raw_len: u64` | `stored_len: u64`.
   Only `codec = 0` (raw uncompressed, `raw_len == stored_len`) is valid in v1 (`codec = 1` is reserved for future zstd compression and MUST be rejected by v1 readers).
4. Chunk authentication trailer (starting at `trailer_offset`):
   - `chunk_count: u32` — MUST equal `max(1, ceil(trailer_offset / chunk_size))`.
   - `chunk_hashes: [B3Id; chunk_count]` — for each slice `i` of `bytes[0..trailer_offset]` split into `chunk_size`-byte chunks (last chunk may be shorter), `chunk_hashes[i] = BLAKE3_derive_key(CTX_PACK_CHUNK, i_le64 || chunk_slice)`.
   - `pack_root: B3Id` (32 bytes).
   - `end_magic[8] = "BOLTEND1"`.
   - `trailer_offset: u64` (8 bytes).

Chunk Merkle root (`compute_chunk_merkle_root`):

Define `node(level: u32, left: B3Id, right: Option<B3Id>)`:
- If `right` is `Some(r)`: `BLAKE3_derive_key(CTX_PACK_ROOT, level_le32 || left || 0x02 || r)`
- If `right` is `None`: `BLAKE3_derive_key(CTX_PACK_ROOT, level_le32 || left || 0x01)`

Compute `pack_root` over `chunk_hashes[0..N]`:
- If `N == 0`: `pack_root = node(0, ZERO_B3, None)`.
- Otherwise, let `cur = chunk_hashes` and `level = 1`. While `cur.len() > 1`, pair adjacent elements `(cur[2k], cur[2k+1])` with `node(level, left, Some(right))`; if `cur.len()` is odd, promote the final unpaired element with `node(level, last, None)`. Increment `level` and repeat until `cur.len() == 1`.
- Finally, compute `pack_root = node(0, cur[0], None)` (this also handles the single-chunk `N == 1` case cleanly via level 0).

Note: `pack_root` authenticates the sequence of chunk hashes via the Merkle levels, and `chunk_count` is checked against `ceil(trailer_offset / chunk_size)` on read; `chunk_count` is not hashed separately into `pack_root`.

### 4.3 `B3Index` v1 (`BOLTIX01`)

Binary layout:

- `body`: `magic[8] = "BOLTIX01"` | `count: u32` | `count` records sorted in ascending UTF-8 byte order by `path`, each:
  `mode: u32` | `mtime_sec: u64` | `mtime_ns: u32` | `size: u64` | `id: [u8; 32]` | `path_len: u32` | `path_utf8[path_len]`
- `checksum`: `BLAKE3_derive_key(CTX_INDEX, body)` (32 bytes).

Constraints and known limits in 0.5.0:
- Paths MUST be valid UTF-8. Repositories containing non-UTF-8 filenames cannot currently be converted or checked out in BLAKE3-only mode.
- `bolt status` compares `(mode, size, mtime_sec, mtime_ns)` against the filesystem and skips re-hashing when all four match. It does not store inode, ctime, or a racy-clean timestamp guard, so a file rewritten with identical byte length within the same filesystem mtime tick is not flagged until its mtime or size changes.

### 4.4 `audit.log`

UTF-8 line-delimited text file. Each non-empty line has 8 tab-separated (`0x09`) fields:

`<entry_b3>\t<prev_b3>\t<unix_secs>\t<action>\t<refname>\t<old_b3>\t<new_b3>\t<source>\n`

- `payload` is everything after the first `\t` up to (excluding) `\n`.
- `entry_b3` MUST equal `BLAKE3_derive_key(CTX_AUDIT, payload)`.
- For the first line, `prev_b3` MUST be `ZERO_B3`; for every subsequent line, `prev_b3` MUST equal the previous line's `entry_b3`.
- Escaping: before writing `action`, `refname`, and `source`, ASCII/Unicode control and bidirectional-formatting characters are replaced with `?`, and `\t`, `\n`, and `\r` are replaced with ASCII space (`0x20`).

### 4.5 `legacy-sha1.map` (`BOLTMAP1`)

Binary layout:

- `body`: `magic[8] = "BOLTMAP1"` | `count: u32` | `count` records of `(legacy_sha1: [u8; 20], b3_commit: [u8; 32])` strictly ascending by `legacy_sha1` (duplicates or unsorted keys MUST be rejected).
- `checksum`: `BLAKE3_derive_key(CTX_LEGACY_MAP, body)` (32 bytes).

`bolt inspect` matches full 40-hex legacy SHA-1 strings against this map; abbreviated SHA-1 prefixes are not resolved.

### 4.6 Detached signatures (`BOLTWIT1`)

Binary layout of `.git/bolt/witnesses/<64-hex target_id>/<64-hex record_id>.wit`:

- `body`: `magic[8] = "BOLTWIT1"` | `target_kind: u8` (`B3Kind`: 1–4) | `target_id: [u8; 32]` | `suite_tag: [u8; 8]` | `payload_len: u32` | `payload[payload_len]`
- `checksum`: `BLAKE3_derive_key(CTX_WITNESS, body)` (32 bytes).
- `record_id` equals `checksum` (`BLAKE3_derive_key(CTX_WITNESS, body)`).

Reserved suite tag: `"GPGSIG01"` for legacy `gpgsig` commit headers and trailing tag signature armor copied verbatim at conversion.

### 4.7 `b3-wire` v1 (`BOLTWIR1`)

Binary bundle layout used by local `clone`, `fetch`, `push`, and `repair`:

1. `magic[8] = "BOLTWIR1"`
2. `cap_len: u32` | `cap_utf8[cap_len]` — MUST contain `"object-format=blake3"`. Current sender string: `"object-format=blake3 b3pack=v1 chunk-size=65536"`.
3. `ref_count: u32` | `ref_count` records of `(name_len: u32 | name_utf8[name_len] | id: [u8; 32])`.
4. `pack_len: u64` | `pack_bytes[pack_len]` — a complete `B3Pack` v1 stream; receivers MUST verify every 64 KiB chunk hash and `pack_root` before installing the pack or updating any ref.
5. `witness_count: u32` | `witness_count` records of `(wit_len: u32 | wit_bytes[wit_len])` — each decoded and checksum-verified as `BOLTWIT1`.

Trailing bytes MUST be rejected.

Current v0.5.0 limits: `b3-wire` enforces no explicit maximum bundle size beyond available memory, and `bolt fetch` / `bolt push` overwrite destination refs directly without fast-forward checks.

### 4.8 Cutover Manifest Digest (`CTX_MANIFEST`)

During `git bolt upgrade --b3-only`, the manifest digest is `BLAKE3_derive_key(CTX_MANIFEST, payload)` where `payload` is the concatenation of:

1. Migrated refs sorted ascending by UTF-8 refname:
   `ref_count: u32` followed by `ref_count` entries of `(name_len: u32 | name_utf8[name_len] | target_b3: [u8; 32])`.
2. Preserved detached signatures sorted ascending by `(target_id, suite_tag, payload)` and deduplicated:
   `witness_count: u32` followed by `witness_count` entries of `(target_kind: u8 | target_id: [u8; 32] | suite_tag: [u8; 8] | payload_len: u32 | payload[payload_len])`.
3. Legacy SHA-1 map sorted ascending by `legacy_sha1` and deduplicated:
   `map_count: u32` followed by `map_count` entries of `(legacy_sha1: [u8; 20] | b3_commit: [u8; 32])`.

## 5. Optional digest-pinned ref names

To parse an optional commit pin from a ref name:

1. Split the ref name on `'/'` into path segments, and split each segment on `'.'` or `'+'` into tokens.
2. For any token starting with `"blake3-"`, let `payload` be the remainder:
   - If `payload` is exactly 64 ASCII hex characters, decode it strictly as lowercase hex (rejecting uppercase). If multiple pins appear in the same ref name and disagree, reject.
   - Otherwise, if `payload` has length `>= 40` (chosen to catch truncated or mistyped SHA-1/SHA-256/BLAKE3 hashes while still allowing short human labels like `blake3-v2`) or contains any of `'~'`, `'^'`, `'@'`, `':'`, reject as a malformed pin.
3. If a valid pin was found and the ref string contains `'^'`, `'~'`, or `".."`, reject as an ambiguous revision walk.

When enforced on an annotated tag ref (such as `refs/tags/v1.0+blake3-<64-hex>`), the pin binds the peeled target commit's `b3_commit` ID, not the tag object's `b3_tag` ID.
