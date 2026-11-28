# `git-bolt` Design & Architecture

> **Pre-1.0 — Experimental & Unsupported.** `git-bolt` (`bolt`, v0.5.0) is under active development. Wire formats, object layouts, context strings, and CLI flags may still change incompatibly before 1.0. Written primarily by an AI assistant at the direction of this repository's owner; **no independent human cryptographic audit has been performed**. Do not rely on `git-bolt` to protect production repositories or high-stakes assets yet.

---

## 1. Overarching Goals and Enabling Sub-Goals

`git-bolt` is designed around **two overarching goals**:

1. **Achieve de facto standardization:** make adoption so frictionless, normal-looking, and obviously beneficial that virtually everyone in the Git ecosystem — solo developers, open-source projects, corporate monorepos, and GitHub-scale hosting providers — upgrades to it.
2. **Protect users end-to-end across attacks and operational failures:**
   - **Prevent** exploitation, hash-collision substitution, storage corruption, and operational mistakes;
   - **Detect** attacks, mirror tampering, unauthorized ref moves, and disk bitrot automatically;
   - **Investigate and diagnose** attacks and failures rapidly with exact, tamper-evident attribution (which remote/actor moved a ref, when, which exact 64 KiB pack chunk failed, and which object OIDs were affected);
   - **Remediate** attacks and failures cleanly without panic or history destruction (forensic quarantine preserving evidence, audit-log rollback, and surgical recovery of verified objects from clean mirrors).

Three **enabling sub-goals** serve those overarching goals:

- **Frictionless adoption & positive network externalities:** One person adopting `git-bolt` imposes **zero or negligible negative externality** on colleagues who have not upgraded (normal repo/branch/tag names, zero GitHub UI clutter, zero `core.hooksPath` clashes, zero broken pushes, untouched GPG/SSH signatures). Whenever two or more people adopt `git-bolt`, they immediately generate a **positive network externality** for each other by silently verifying each other's trees and history with BLAKE3.
- **Simplicity:** Keep `git-bolt` radically lean — **one** runtime dependency (`blake3-servil-core = "=0.11.0"`), `#![forbid(unsafe_code)]`, zero explicit `Drop` implementations, zero `debug_assert!`s, zero signature-library coupling, and zero permanent bidirectional SHA-1 ↔ BLAKE3 translation complexity.
- **Speed (especially at GitHub / monorepo scale):** Eliminate the primary computation and data bottlenecks of legacy SHA-1 Git:
  1. Serial **`SHA1DC`** (SHA-1 collision detection) on every `add`, `commit`, `fsck`, `clone`, `fetch`, `index-pack`, and `status` — replaced by single-threaded SIMD **`blake3-servil-core`** (~15–20× higher raw hashing throughput, tree-parallelizable for large blobs/packs).
  2. **Serial end-of-pack SHA-1 checksums & opaque pack failures** — replaced by explicit object directories and **64 KiB BLAKE3 chunk Merkle trees** (`B3Pack`), enabling fast verification, unauthenticated-mirror/CDN offload, and chunk-exact fault pinpointing.
  3. **Signature bloat inside commit objects** — Stage 4 keeps commits tiny (~250 B) and stores any detached witnesses (`WitnessStore`) out-of-band so commit-graph traversal stays hot in cache.

### Explicit Non-Goal vs. True Goal on SHA-1

- **Non-goal:** Extirpating historical SHA-1 ASCII strings from old commit messages or issue trackers (nobody cares if an old commit message says `"Reverts abc1234"`).
- **True goal:** Eliminating **reliance on a live SHA-1 implementation** in daily client/server/CI software, and eliminating the **computation and data bottlenecks** caused by SHA-1 / SHA1DC compatibility once a team flips the Stage 4 `b3-only` switch.

### Why Standard Workflows Come First (and Unusual Naming Features Are Deferred)

A major threat to **de facto standardization** is surprising developers with unfamiliar naming conventions (such as embedding hashes in tag names or cryptographic keys in repository URLs) before they have even tried the tool. Therefore:

- The entire **Stage 1 → Stage 2 → Stage 3 → Stage 4 (`b3-only`)** journey in `git-bolt` works **100% with ordinary repository names, ordinary branch names (`main`), and ordinary tag names (`v1.0.0`)**.
- Optional digest-bound tag names (`+blake3-<64>`) are deferred strictly to the Advanced Appendix.
- Optional post-quantum `BLINCS-48-X` signatures and `.blincs-<52>` self-certifying names live in a **completely separate crate** (`git-signet`, depending on `signet`) — `git-bolt` itself has **zero dependency on `signet`**.

---

## 2. The 4-Stage Team Upgrade Process

Unlike Git's official SHA-256 transition (`extensions.compatObjectFormat`), which tries to run a complex live bidirectional SHA-1 ↔ SHA-256 translation forever, `git-bolt` separates adoption into **three overlay stages on unmodified stock Git** followed by a **clean, deterministic, one-way Stage 4 (`b3-only`) cutover**:

| Stage | Mode | Backwards Compat | Normal-Workflow Experience | Positive Externality & Outcome |
|---|---|---|---|---|
| **Stage 1** | **Invisible-Frictionless** | 100% compatible with stock Git & GitHub | Individual devs run `git bolt enable` and keep typing plain `git`. Hidden `bolt-tree` / `bolt-parent` (and `bolt-gitlink`) BLAKE3 headers attach automatically; `reference-transaction` silently verifies incoming trees and chains. | Zero disruption to non-upgraded teammates; any 2+ adopters automatically protect each other's commits and trees. |
| **Stage 2** | **Visible / Audit** | 100% compatible with stock Git & GitHub | Team adds `git bolt fsck` / `git bolt check` in CI, inspects `git bolt coverage`, and optionally sets `bolt.missing = warn`. | Visibility into adoption progress across branches/tags with zero workflow or naming changes. |
| **Stage 3** | **Required-or-Error-Out** | Requires `git-bolt` for active devs & CI | Team runs `git bolt policy --missing error`. Any incoming ref lacking verified BLAKE3 headers fails closed. | Proves 100% of active devs, bots, and CI runners have upgraded before breaking legacy SHA-1 Git. |
| **Stage 4** | **`b3-only` Mode** | Clean break from legacy SHA-1 Git (stock Git fails closed cleanly) | Team runs deterministic one-way `git bolt upgrade --b3-only`. Live SHA-1 / SHA1DC disappears; pure-BLAKE3 `src/b3_store/` takes over (`B3Pack`, `B3Index`, `audit.log`, `legacy-sha1.map`, `b3-wire`). | **3–14.5× real-world speedups measured on Apple M6**, zero live SHA-1 attack surface, ~2,100-line zero-SHA-1 core, chunk-exact diagnosis & surgical mirror repair. |

---

## 3. Core Architectural Insight: One Canonical BLAKE3 Model Across All 4 Stages

Even though removing historical SHA-1 text strings is not an ideological goal, computing **one canonical SHA-1-free, witness-free BLAKE3 identity** from Stage 1 onward delivers massive **simplicity and zero-breakage cutover** wins:

- **Blob (`b3_blob`):** `BLAKE3(CTX_FILE, raw_bytes)` — identical in Stages 1–3 and Stage 4.
- **Tree (`b3_tree`):** `BLAKE3(CTX_DIR, canonical_tree_bytes)` — canonical octal modes, canonical Git sort order, tagged `160000` gitlinks (`0x01 || sha1` vs. `0x02 || sub_b3`). In Stage 4, the stored tree object **is** `canonical_tree_bytes` (zero re-serialization!).
- **Commit (`b3_commit`):** `BLAKE3(CTX_COMMIT, canonical_commit_bytes)` — exact Git-style text with `tree <64-hex b3_tree>` and `parent <64-hex b3_parent>`, stripping wrapper/witness headers (`bolt-*`, `signet-*`, `gpgsig*`).
  - Unifies plain and carrying commits into **one** hash function (no `CTX_PLAIN` vs. `CTX_COMMIT` split).
  - Adding `bolt-tree`/`bolt-parent` headers or attaching/upgrading detached signatures never changes `b3_commit`.
  - Every `git bolt id` computed in Stages 1–3 **is already the exact Stage 4 native commit OID** — zero broken pins, zero broken references on cutover!
- **Annotated Tag (`b3_tag`):** `BLAKE3(CTX_TAG, canonical_tag_bytes)` — replaces `object <sha1>` with `object <b3_target>` and strips trailing signature armor cleanly (never injecting custom headers into stock Git tag objects, since strict `git -c fsck.extraHeaderEntry=error fsck` rejects them).

---

## 4. Stage 4 (`b3-only` Mode) Architecture

### 4.1 Structural Zero-SHA-1 Isolation (`src/b3_store/`)
The entire Stage 4 engine lives under `src/b3_store/` (~2,100 lines of `#![forbid(unsafe_code)]`, `0 Drop`, `0 debug_assert!` Rust). `tools/counts.py` enforces structurally on every build that `src/b3_store/` contains **zero** imports of `crate::git`, **zero** imports of `crate::overlay`, and **zero** `std::process::Command` calls.

### 4.2 Formats
- **Fail-closed repo marker:** `.git/config` sets `core.repositoryformatversion = 1` + `extensions.objectFormat = blake3` (with an empty `.git/objects/` marker dir), causing stock legacy `git` to fail closed immediately with `error: invalid value for 'extensions.objectformat': 'blake3'`.
- **`B3Pack` v1 (`.git/bolt/packs/<pack_root>.b3pk`):** Explicit fixed-width object directory (`58 B/entry`) + payload stream (`CODEC_RAW = 0` today; `CODEC_ZSTD = 1` reserved) + **64 KiB chunk BLAKE3 Merkle tree** (`CTX_PACK_CHUNK` / `CTX_PACK_ROOT`). Enables fast direct verification and exact 64 KiB chunk + object OID corruption pinpointing.
- **`B3Index` v1 (`.git/bolt/index.b3`):** Sorted working-tree dircache `(mode, mtime, size, b3_blob[32], path)` authenticated by `CTX_INDEX`.
- **Hash-chained `audit.log` (`.git/bolt/audit.log`):** Append-only BLAKE3-chained log (`CTX_AUDIT`) of every ref movement (`commit`, `tag`, `clone`, `fetch`, `push`, `upgrade-b3-only`, `quarantine-rollback`), giving tamper-evident forensic provenance.
- **Static read-only `legacy-sha1.map` (`.git/bolt/legacy-sha1.map`):** Sorted 52-byte records `(legacy_sha1[20], b3_commit[32])` authenticated by `CTX_LEGACY_MAP`, emitted once during cutover so `bolt inspect <40-hex-sha1>` resolves legacy references via pure binary search with zero SHA-1 code.
- **Generic detached `WitnessStore` (`.git/bolt/witnesses/`):** Suite-agnostic `(target_kind, target_oid, suite_tag[8], payload)` records authenticated by `CTX_WITNESS`. Preserves any legacy `gpgsig` / signed-tag armor verbatim on cutover and lets external signing tools (GPG, SSH, or `git-signet`) plug in cleanly while keeping commit objects ~250 B.

### 4.3 Wire Protocol (`b3-wire` v1)
`BOLTWIR1` frames `(capabilities = "object-format=blake3 b3pack=v1 chunk-size=65536", refs, B3Pack, detached_witnesses)`. Receivers verify every 64 KiB chunk and the chunk Merkle root before installing any pack or updating any ref, enabling safe offload to unauthenticated HTTP CDNs and public mirrors.

### 4.4 Stage 3 → Stage 4 Cutover Process
1. **Preflight (`git bolt upgrade --b3-only --dry-run`):** Verifies 100% of reachable carrying chains, reports object/witness/submodule counts, and emits a deterministic 64-hex **Cutover Manifest Digest** (`CTX_MANIFEST`). Any two engineers running preflight on identical Stage 3 mirrors obtain the exact same Manifest Digest.
2. **Cutover (`git bolt upgrade --b3-only [--out <dir>]`):** Runs the final SHA-1 read ever, emits native `B3Pack`, `WitnessStore`, `B3Index`, `legacy-sha1.map`, `refs/`, `HEAD`, and genesis `audit.log` entries, archives legacy `.git/{objects,index,packed-refs,refs}` (for in-place upgrades), and runs full Stage 4 `b3_fsck` before returning.

---

## 5. Measured Benefits Once Stage 4 (`b3-only`) Is Activated

Empirically measured head-to-head on Apple M6 (macOS arm64, stock `git 2.56.1` with `SHA1DC` + zlib vs. `git-bolt 0.5.0` Stage 4 `b3-only` with strictly single-threaded `blake3-servil-core = "=0.11.0"`, `python3 tools/bench.py`, full details in [`BENCHMARKS.md`](BENCHMARKS.md)):

- **`3.42×` faster `fsck --full`** on real `signet` repo (`8.98 ms` vs. `30.68 ms`), **`6.09×` faster** on 64 MiB mixed repo (`31.77 ms` vs. `193.66 ms`), and **`6.37×` faster** on 128 MiB binary assets (`57.59 ms` / `2,223 MB/s` vs. `367.06 ms` / `349 MB/s`).
- **`2.03×` faster verified `clone`** (`file://` wire transport) on real `signet` repo (`19.91 ms` vs. `40.38 ms`) and **`2.78×` faster** on 128 MiB binary assets (`159.82 ms` / `801 MB/s` vs. `444.46 ms` / `288 MB/s`).
- **`15.49×` faster `init + add + commit`** on 64 MiB mixed repo (`79.13 ms` vs. `1,225.46 ms`), **`18.24×` faster** on 128 MiB binary assets (`103.47 ms` / `1,237 MB/s` vs. `1,886.94 ms` / `68 MB/s`), and **`14.72×` faster** adding a 16 MiB random blob (`18.71 ms` vs. `275.42 ms`).
- **`1.59×` faster `status`** (`2.52 ms` vs. `4.02 ms`), **`1.97×` faster `log -n 40`** (`1.98 ms` vs. `3.90 ms`), and **`1.64×` faster `log -n 300`** (`2.67 ms` vs. `4.38 ms`).
- **Radical simplicity:** **3 total crates** in `Cargo.lock` (`git-bolt`, `blake3-servil-core`, `blake3-servil-version`), zero SHA-1 code in Stage 4, zero `unsafe`, zero `Drop`, and chunk-exact incident diagnostics (`fsck` + `audit-log` + `quarantine` + `repair`).
