# `git-bolt` (`bolt`)

> **Pre-1.0 — Experimental & Unsupported.** `git-bolt` (`v0.5.0`) is under active development; wire formats, storage layouts, context strings, and CLI flags may still change incompatibly before 1.0. Written primarily by an AI assistant at the direction of this repository's owner; **no independent human cryptographic audit has been performed**. Do not rely on `git-bolt` to protect production repositories or high-stakes assets yet.

**Install once, keep typing plain `git` with your exact normal repo, branch, and tag names — get invisible BLAKE3 protection today, and flip one switch when your team is ready to drop SHA-1 for a faster, simpler, pure-BLAKE3 Git.**

`git-bolt` depends on **one** runtime crate: [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3) (`=0.11.0`, strictly single-threaded, zero background threads). It is `#![forbid(unsafe_code)]`, has zero explicit `Drop` implementations, zero `debug_assert!`s, and zero signature-library dependencies.

---

## The Simple Story: Total Victory Without Changing How You Work

Maya and Sam work on an ordinary Git repository (`acme/app`, branch `main`, tags `v1.0.0`, `v2.0.0`). Neither of them wants weird branch names, weird tag names, new key management, or broken teammates. Here is their entire journey from legacy SHA-1 Git to pure-BLAKE3 Git:

### Stage 1 — Invisible (Day 1, Zero Friction)
Maya installs `git-bolt` and runs one command:

```sh
git bolt enable
```

She keeps typing plain `git commit`, `git push`, `git pull`, `git merge`, and `git tag v1.0.0`.
- Nothing visible changes on GitHub, in `git log`, in branch/tag lists, or in `core.hooksPath`.
- Teammates who have not installed `git-bolt` notice **nothing** (zero negative externality).
- Behind the scenes, each commit Maya creates carries hidden `bolt-tree` and `bolt-parent` BLAKE3 headers (stored in standard Git commit headers that stock Git transfers and ignores; commits already carrying GPG/SSH signatures are left untouched).
- When Sam also runs `git bolt enable`, Maya and Sam immediately generate a **positive network externality** for each other: every `git fetch` / `git pull` / `git bolt fsck` silently verifies each other's trees and commit chains with BLAKE3, catching SHA-1 collision swaps and mirror tampering automatically.

### Stage 2 — Visible Coverage & CI Checks (Still 100% Normal Git)
As more teammates adopt `git-bolt`, the team adds `git bolt fsck` to CI and checks adoption progress with:

```sh
git bolt coverage
git bolt policy --missing warn --local
```

Still zero workflow changes, zero renamed branches, zero renamed tags.

### Stage 3 — Required-or-Error-Out (Proving Readiness)
Once `git bolt coverage` shows every active contributor and CI runner is emitting BLAKE3 headers, the team flips enforcement on:

```sh
git bolt policy --missing error --local
```

Now any incoming remote commit or tag lacking verified BLAKE3 headers fails closed. Every active developer and CI pipeline is proven ready before breaking backwards compatibility with stock SHA-1 Git.

### Stage 4 — `b3-only` Mode (Drop SHA-1, Get Faster & Simpler!)
When the team is ready to break backwards compatibility with legacy SHA-1 Git for **maximum speed, security, and simplicity**, they run:

```sh
git bolt upgrade --b3-only --dry-run    # verifies 100% of history + prints deterministic Manifest Digest
git bolt upgrade --b3-only              # deterministic one-way cutover to pure BLAKE3
```

What happens the moment Stage 4 activates:
- **Zero live SHA-1 / SHA1DC:** All daily operations (`status`, `add`, `commit`, `tag`, `log`, `checkout`, `clone`, `fetch`, `push`, `fsck`, `inspect`, `audit-log`, `quarantine`, `repair`) run inside `src/b3_store/`, which contains **zero** SHA-1 code and never invokes stock `git`.
- **Fail-closed safety against legacy Git:** `.git/config` sets `extensions.objectFormat = blake3`, so legacy stock `git` immediately refuses to open or corrupt the repository.
- **Exact continuity:** Every commit's 64-hex BLAKE3 ID (`git bolt id`) is **bit-for-bit identical** before and after cutover. Old 40-hex SHA-1 commit mentions in commit messages or bug trackers still resolve instantaneously via `bolt inspect <old-sha1>` using a static read-only `legacy-sha1.map` (pure binary search, zero SHA-1 hashing).
- **Tamper-evident forensics & surgical recovery:** Every `B3Pack` is authenticated by a **64 KiB BLAKE3 chunk Merkle tree**, and every ref move is recorded in a BLAKE3 hash-chained `audit.log`. If a single bit flips on disk or in transit, `bolt fsck` pinpoints the **exact corrupted 64 KiB chunk and object OID**, `bolt quarantine` preserves forensic evidence (and can roll back a ref from `audit.log`), and `bolt repair --from <clean-mirror>` surgically recovers only the missing/damaged objects by verified BLAKE3 ID.

And nobody on the team **ever** had to change a single repository URL, branch name, or tag name.

---

## Measured Stage 4 (`b3-only`) Speed vs. Stock Git (`SHA1DC`)

Measured on an Apple M6 (macOS arm64, stock `/opt/homebrew/bin/git` with `SHA1DC` + zlib vs. `git-bolt 0.5.0` Stage 4 `b3-only` with strictly single-threaded `blake3-servil-core = "=0.11.0"`, median wall time across repeated runs):

| Workload / Operation | Stock Git (`SHA1DC`) | `git-bolt` Stage 4 (`b3-only`) | Speedup |
|---|---:|---:|---:|
| Real `signet` repo (`846` objects) — `fsck --full` | `30.68 ms` | **`8.98 ms`** | **`3.42×`** |
| Real `signet` repo — `clone` (`file://` wire transport) | `40.38 ms` | **`19.91 ms`** | **`2.03×`** |
| Real `signet` repo — `log -n 40` / `log -n 300` | `3.90 / 4.38 ms` | **`1.98 / 2.67 ms`** | **`1.97× / 1.64×`** |
| Real `signet` repo — `add + commit` (`4 KiB` edit) | `13.01 ms` | **`5.00 ms`** | **`2.60×`** |
| `64 MiB` mixed repo (`1,032` files) — `init + add + commit` | `1,225.46 ms` | **`79.13 ms`** | **`15.49×`** |
| `64 MiB` mixed repo — `fsck --full` | `193.66 ms` | **`31.77 ms`** | **`6.09×`** |
| `16 MiB` random blob — `add + commit` | `275.42 ms` | **`18.71 ms`** | **`14.72×`** |
| `128 MiB` binary assets — `init + add + commit` | `1,886.94 ms` (`68 MB/s`) | **`103.47 ms`** (**`1,237 MB/s`**) | **`18.24×`** |
| `128 MiB` binary assets — `fsck --full` | `367.06 ms` (`349 MB/s`) | **`57.59 ms`** (**`2,223 MB/s`**) | **`6.37×`** |
| `128 MiB` binary assets — `clone` (`file://` wire) | `444.46 ms` (`288 MB/s`) | **`159.82 ms`** (**`801 MB/s`**) | **`2.78×`** |

Full methodology, disk-size trade-offs (`CODEC_RAW = 0` vs. zlib), Stage 1 overlay cost, and reproduction script (`python3 tools/bench.py`) are in [`BENCHMARKS.md`](BENCHMARKS.md).

---

## Command Reference

### Stages 1–3 (Stock Git Overlay)
- `git bolt enable [--global | --local]` — install Git 2.56+ native `[hook]` entries (`hook.bolt-*`; `core.hooksPath` untouched).
- `git bolt disable [--global | --local]` — remove `git-bolt` hooks.
- `git bolt coverage` — show how many refs carry BLAKE3 headers and list plain tips.
- `git bolt policy --missing ignore|warn|error [--global | --local]` — set Stage 1 / Stage 2 / Stage 3 missing-header enforcement.
- `git bolt id [<rev>]` — print a commit's canonical 64-hex BLAKE3 ID (identical across Stages 1–4).
- `git bolt check [<rev>] [--expect <64-hex>] [--no-shallow]` — verify BLAKE3 commit/tree chain.
- `git bolt fsck` — verify all refs (works in both Stages 1–3 and Stage 4).

### Stage 3 → Stage 4 Cutover
- `git bolt upgrade --b3-only --dry-run` — verify 100% of reachable history and print the deterministic 64-hex Cutover Manifest Digest without modifying disk.
- `git bolt upgrade --b3-only [--out <dir>]` — perform deterministic one-way cutover (in-place or into `<dir>`) and run full Stage 4 `fsck`.

### Stage 4 (`b3-only` Native Engine — Zero SHA-1)
- `bolt init [<dir>]`, `bolt status`, `bolt add <path>...`, `bolt commit -m <msg>`, `bolt tag <name> [<rev>] [-m <msg>]`, `bolt log [<rev>] [-n <count>]`, `bolt checkout <rev>`
- `bolt clone <src-dir> <dst-dir>`, `bolt fetch <remote-dir>`, `bolt push <remote-dir> <ref>` (chunk-verified `b3-wire` v1)
- `bolt inspect <rev|b3|legacy-sha1>` — inspect object metadata, detached witnesses, and legacy SHA-1 mappings
- `bolt audit-log` — verify and display the BLAKE3 hash-chained ref-transaction log
- `bolt fsck` — full chunk + object + graph + index + legacy-map + audit-log check with exact 64 KiB chunk fault pinpointing
- `bolt quarantine [--rollback <ref>]` — isolate corrupted packs into `.git/bolt/quarantine/` (preserving evidence) and optionally roll back a ref from `audit.log`
- `bolt repair --from <mirror-dir>` — quarantine damaged packs and surgically recover missing/corrupted objects from a clean mirror by verified BLAKE3 ID

---

## Documentation

- [`DESIGN.md`](DESIGN.md) — overarching goals, enabling sub-goals, 4-stage upgrade process, Stage 4 architecture, and concrete Stage 4 benefits.
- [`SPEC.md`](SPEC.md) — normative byte-level specification covering Stages 1–3 and Stage 4 (`b3-only`).
- [`BENCHMARKS.md`](BENCHMARKS.md) — head-to-head Apple M6 benchmarks (`python3 tools/bench.py`) vs. stock Git 2.56.1 (`SHA1DC` + zlib).
- [`QUALITY.md`](QUALITY.md) — safety counts, Stage 4 zero-SHA-1 isolation checks, and 12 planted-fault controls.
- [`SECURITY.md`](SECURITY.md) — threat model across Stages 1–4 and private vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — running tests, planted-fault controls, and `tools/land.py`.

---

## Appendix: Optional Advanced Features (Completely Deferred)

You never need either feature below to adopt `git-bolt` or complete the upgrade to Stage 4 `b3-only` mode:

1. **Optional digest-bound tag names (`+blake3-<64>`):** If you ever want an immutable dependency pin inside a tag name (e.g. `v2.4.0+blake3-<64-hex>`), `git-bolt` recognizes and enforces `+blake3-<64>` automatically in both Stages 1–3 and Stage 4 (`SPEC.md §2`).
2. **Optional post-quantum commit/tag signatures & self-certifying names (separate crate):** If you also want post-quantum `BLINCS-48-X` whole-snapshot signatures and `.blincs-<52>` self-certifying repository/branch names, see the separate [`git-signet`](https://github.com/jasonhadler25/git-signet) companion crate built on [`signet`](https://github.com/jasonhadler25/signet). `git-bolt` itself does **not** depend on `signet`; its Stage 4 `WitnessStore` stores detached binary witnesses generically so any external signing tool (GPG, SSH, or `git-signet`) composes cleanly without bloating `git-bolt`.

---

## Licensing

Use `git-bolt` under **any one** of: `MIT`, `Apache-2.0`, `TGPPL-1.0`, or `BOSL-1.0` (`LICENSE-*`).
