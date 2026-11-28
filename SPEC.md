# `git-bolt` Unified Specification (v0.5.0, Stages 1–4, Pre-1.0)

> **Pre-1.0 — Experimental & Unsupported.** This specification is not yet frozen and may change incompatibly before 1.0.

This document normatively defines all byte formats, domain-separation strings, Stage 1–3 stock-Git overlay rules, Stage 4 `b3-only` native storage/wire formats, and optional advanced appendix rules implemented by `git-bolt` (`bolt`).

---

## 1. Domain-Separation Context Strings

All digests use **BLAKE3-256 `derive_key` mode** (`blake3-servil-core = "=0.11.0"`, strictly single-threaded) with disjoint context strings:

| Role | `BLAKE3_derive_key` context string |
|---|---|
| File blob (`b3_blob`) | `"git-bolt 2026-11-28 file"` |
| Canonical tree (`b3_tree`) | `"git-bolt 2026-11-28 directory"` |
| Canonical commit (`b3_commit`) | `"git-bolt 2026-11-28 commit"` |
| Canonical annotated tag (`b3_tag`) | `"git-bolt 2026-11-28 tag"` |
| `B3Pack` 64 KiB chunk | `"git-bolt 2026-11-28 pack-chunk"` |
| `B3Pack` Merkle tree node / root | `"git-bolt 2026-11-28 pack-root"` |
| `B3Index` checksum | `"git-bolt 2026-11-28 index"` |
| Hash-chained `audit.log` entry | `"git-bolt 2026-11-28 audit-log"` |
| Stage 3 → Stage 4 Cutover Manifest | `"git-bolt 2026-11-28 manifest"` |
| `legacy-sha1.map` checksum | `"git-bolt 2026-11-28 legacy-map"` |
| Detached witness record checksum | `"git-bolt 2026-11-28 witness"` |

---

## 2. Unified Canonical Object Model (Identical in Stages 1–3 and Stage 4)

### 2.1 File Blob (`b3_blob`)
`b3_blob = BLAKE3_derive_key("git-bolt 2026-11-28 file", raw_blob_bytes)` (zero `"blob <len>\0"` framing).

### 2.2 Canonical Tree (`CanonicalTree` and `b3_tree`)
Entries appear in canonical Git tree order (directories sorted as if suffixed with `/`). Parsers reject empty names, `.`, `..`, `/`, NUL bytes, non-octal modes, leading-zero modes in canonical trees, duplicates, unsorted entries, cycles, and depth `> 4,096`. Modes strip leading zeros (`040000` → `40000`).

Each encoded entry is:
- **Directory (`40000`):** `b"40000 " || name || 0x00 || b3_subtree (32 B)`
- **File / symlink (`100644`, `100755`, `120000`, etc.):** `canon_mode || 0x20 || name || 0x00 || b3_blob (32 B)`
- **Gitlink (`160000`):**
  - `b"160000 " || name || 0x00 || 0x02 || sub_b3_commit (32 B)` when resolved to a BLAKE3 submodule commit; or
  - `b"160000 " || name || 0x00 || 0x01 || sub_sha1 (20 B)` for an unmigrated legacy SHA-1 submodule.

`b3_tree = BLAKE3_derive_key("git-bolt 2026-11-28 directory", canonical_tree_bytes)`. In Stage 4, stored tree bytes **are** `canonical_tree_bytes`.

### 2.3 Canonical Commit (`CanonicalCommit` and `b3_commit`)
Given `tree_b3` (32 B), ordered `parent_b3s` (`0..k` × 32 B), semantic headers (all commit headers except stripped transport/witness headers `tree `, `parent `, `bolt-tree `, `bolt-parent `, `bolt-gitlink `, `signet-tree `, `signet-parent `, `gpgsig `, `gpgsig-sha256 ` and their indented continuations), and optional body:

```text
tree <64-hex b3_tree>\n
parent <64-hex b3_parent_0>\n
...
<semantic headers in original order>\n
[\n<commit body>]
```

`b3_commit = BLAKE3_derive_key("git-bolt 2026-11-28 commit", canonical_commit_bytes)`. Plain commits, carrying commits in Stages 1–3, and native commits in Stage 4 all use this exact formula.

### 2.4 Canonical Annotated Tag (`CanonicalTag` and `b3_tag`)
Given `target_b3` (32 B), remaining tag headers (all except `object `), and tag body (with any trailing `-----BEGIN PGP/SSH/SIGNED MESSAGE-----` signature block stripped):

```text
object <64-hex target_b3>\n
<remaining tag headers in original order>\n
[\n<tag body without trailing signature>]
```

`b3_tag = BLAKE3_derive_key("git-bolt 2026-11-28 tag", canonical_tag_bytes)`. In Stage 4, stored tag bytes **are** `canonical_tag_bytes`.

---

## 3. Stages 1–3 Stock-Git Overlay (`bolt-tree`, `bolt-parent`, `bolt-gitlink`)

Carrying commits in stock SHA-1 Git include, directly after `committer`:
- Exactly one `bolt-tree blake3 <40-hex-tree-sha1> <64-hex-b3_tree>` line matching `tree`.
- Exactly one `bolt-parent blake3 <64-hex-b3_parent>` line per `parent`, in exact parent order.
- Zero or more unique `bolt-gitlink blake3 <40-hex-sub-sha1> <64-hex-sub-b3>` lines when local submodule checkouts were resolved at commit time.

Commits carrying an existing `gpgsig` (e.g., GPG/SSH/X.509) are left untouched by `post-commit` so external signatures remain valid. Custom headers are never injected into stock Git annotated tag objects.

`bolt.missing` controls handling of incoming non-local refs lacking `bolt-*` headers:
- `ignore` (Stage 1 default): verify all carrying commits; do not fail on plain tips.
- `warn` (Stage 2): print warning on plain incoming tips.
- `error` (Stage 3): fail closed on plain incoming tips.

---

## 4. Stage 4 (`b3-only` Mode) Native Storage & Wire Formats

### 4.1 Fail-Closed Repository Configuration
`.git/config` sets `core.repositoryformatversion = 1` and `extensions.objectFormat = blake3` (alongside an empty `.git/objects/` directory marker). Legacy stock Git fails closed immediately. All Stage 4 state lives under `.git/bolt/` with standard `HEAD` and `refs/`.

### 4.2 `B3Pack` v1 (`.git/bolt/packs/<pack_root>.b3pk`)
All multi-byte integers are little-endian:
- **Header (24 B):** `b"BOLTPK01"` (8 B) || `chunk_size: u32 = 65536` || `entry_count: u32` || `dir_offset: u64`.
- **Payloads (`24 .. dir_offset`):** raw object bytes (`CODEC_RAW = 0`; `CODEC_ZSTD = 1` reserved).
- **Object Directory (`dir_offset .. trailer_off`, 58 B/entry):** `kind: u8 (1=Blob,2=Tree,3=Commit,4=Tag)` || `codec: u8` || `oid: [u8; 32]` || `offset: u64` || `raw_len: u64` || `stored_len: u64`.
- **Chunk Authentication Trailer (`trailer_off .. EOF`):**
  - `chunk_count: u32 = ceil(trailer_off / chunk_size)`
  - `chunk_hashes: [[u8; 32]; chunk_count]`, where `chunk_hashes[i] = BLAKE3_derive_key(CTX_PACK_CHUNK, u64_le(i) || slice_i)`
  - `pack_root: [u8; 32]` = binary Merkle root of `chunk_hashes` under `CTX_PACK_ROOT`
  - `footer_magic: [u8; 8] = b"BOLTEND1"`
  - `trailer_off: u64`

### 4.3 `B3Index` v1 (`.git/bolt/index.b3`)
`b"BOLTIX01"` (8 B) || `entry_count: u32` || sorted entries `(mode: u32, mtime_sec: u64, mtime_ns: u32, size: u64, oid: [u8; 32], path_len: u32, path_utf8)` || `checksum: [u8; 32]` (`CTX_INDEX`).

### 4.4 Hash-Chained `audit.log` (`.git/bolt/audit.log`)
UTF-8 lines: `<entry_b3>\t<prev_b3>\t<unix_secs>\t<action>\t<refname>\t<old_b3>\t<new_b3>\t<source>\n`, where `entry_b3 = BLAKE3_derive_key(CTX_AUDIT, payload_after_first_tab)` and genesis `prev_b3` is 64 ASCII zeros.

### 4.5 Static Read-Only `legacy-sha1.map` (`.git/bolt/legacy-sha1.map`)
`b"BOLTMAP1"` (8 B) || `entry_count: u32` || sorted `(legacy_sha1: [u8; 20], b3_commit: [u8; 32])` records || `checksum: [u8; 32]` (`CTX_LEGACY_MAP`).

### 4.6 Detached Generic `WitnessStore` (`.git/bolt/witnesses/<target_oid>/<record_id>.wit`)
`b"BOLTWIT1"` (8 B) || `target_kind: u8` || `target_oid: [u8; 32]` || `suite_tag: [u8; 8]` (e.g. `b"GPGSIG01"` for preserved legacy `gpgsig`/tag signatures) || `payload_len: u32` || `payload` || `checksum: [u8; 32]` (`CTX_WITNESS`).

### 4.7 `b3-wire` v1 Transport Bundle (`BOLTWIR1`)
`b"BOLTWIR1"` (8 B) || `caps_len: u32` || `caps_utf8` (MUST contain `"object-format=blake3"`) || `ref_count: u32` || `(name_len: u32, name_utf8, oid: [u8; 32])*` || `pack_len: u64` || `B3Pack bytes` || `witness_count: u32` || `(wit_len: u32, witness_bytes)*`.

### 4.8 Stage 3 → Stage 4 Cutover Manifest Digest
`BLAKE3_derive_key(CTX_MANIFEST, ...)` over sorted `(refname, b3_oid)`, sorted detached witnesses, and sorted `(legacy_sha1, b3_commit)` pairs.

---

## Appendix A (Optional Advanced Feature): Digest-Bound Ref Names (`+blake3-<64>`)

A ref name segment may optionally embed `+blake3-<64-lowercase-hex>` (or `.blake3-<64-lowercase-hex>`). When present, both Stages 1–3 and Stage 4 verify that the ref resolves to that exact `b3_commit` OID and fail closed on malformed `>= 40`-char `blake3-` tokens, conflicting pins, or walk operators (`^`, `~`, `..`).
