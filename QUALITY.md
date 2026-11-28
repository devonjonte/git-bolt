# Quality

> Status: experimental, unsupported, pre-1.0. No human has audited this codebase. See [README.md](README.md).

Following the Servil Software Factory manual, every protection layer below is stated beside what remains outside it.

## Dependencies

`Cargo.lock` contains three entries total:

- `git-bolt` (this crate)
- `blake3-servil-core = "=0.11.0"` (the only direct runtime dependency, providing single-threaded BLAKE3 hashing)
- `blake3-servil-version` (a small version-constant crate depended on by `blake3-servil-core`)

`git-bolt` links no SHA-1 library, no compression library, and no signature library.

## Compiler and script checks

### Rust and Clippy lints (`Cargo.toml`)

- `unsafe_code = "forbid"`: keeps memory safety within Rust's safe subset (outside `blake3-servil-core`'s own SIMD assembly).
- `unused_must_use = "deny"` and `unreachable_patterns = "deny"`: prevent silently ignored `Result` values and dead match arms.
- `clippy::correctness = "deny"` and `clippy::suspicious = "deny"`: fail builds on likely logic bugs.
- `clippy::cast_possible_truncation = "deny"`, `clippy::cast_sign_loss = "deny"`, and `clippy::cast_possible_wrap = "deny"`: forbid silent narrowing or sign-changing integer casts (`as`) when decoding binary file lengths, pack offsets, and object counts, forcing explicit `try_from` conversions.

Limit: these lints do not prevent panics from `.unwrap()` on impossible-looking invariants or out-of-memory aborts on huge inputs.

### Shipped-code safety counts (`tools/counts.py`)

Run by `tools/land.py` and CI (not by `cargo build`). It strips comments, strings, and `#[cfg(test)]` blocks from `src/**/*.rs` and enforces zero count for:

- `unsafe_blocks`: matches `Cargo.toml`'s forbid rule across shipped files.
- `debug_asserts`: invariants worth checking must run in release builds too, not vanish when compiled with `--release`.
- `truncation_allows`: prevents local `#[allow(clippy::cast_possible_truncation)]` overrides.
- `drop_impls`: keeps object teardown simple (crash-only, relying on OS file-handle cleanup and explicit atomic temp-file renames instead of custom `Drop` cleanup logic).
- `stage4_legacy_leaks`: verifies that nothing under `src/b3_store/` mentions `crate::git`, `crate::overlay`, `std::process::Command`, or `Command::new`.

`tools/counts.py --self-test` verifies that five planted violations are caught. The script raises `RuntimeError` explicitly rather than relying on Python `assert`, which `python3 -O` strips.

Limits: `tools/counts.py` is a regex check over source text. It would not catch a hand-written SHA-1 implementation added inside `src/b3_store/`, nor an indirect helper outside `src/b3_store/` that shells out to `git` and is imported under a different name.

## Hazards, protections, and limits

| Hazard | Protection in 0.5.0 | What remains outside it |
|---|---|---|
| Repository redirects `git cat-file` via replace refs or lazy promisor fetches | Overlay Git calls pass `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. | Malicious `.git/config` hooks or a compromised `git` binary on `PATH` are outside scope. |
| Poisoned on-disk digest cache in overlay mode | Overlay verification uses a fresh, memory-only map per run and never reads cached digests from disk. | Costs extra hashing time on every hook invocation (~61–108 ms on our benchmark repos). |
| Oversized metadata object or hook stdin causes unbounded allocation | Overlay metadata reads and hook stdin are capped at 64 MiB; larger inputs return an error. | `B3Pack`, `B3Index`, `b3-wire`, and blob reads in BLAKE3-only mode do not enforce a hard memory cap yet. |
| Deeply nested or cyclic trees exhaust the stack | Tree walks are iterative with a hard depth limit of 4,096; tag peeling stops at depth 64 and rejects cycles. | Extremely wide single directories (millions of entries) can still consume substantial RAM. |
| Terminal escape or bidi-override injection from ref names or commit messages | `sanitize_for_tty` replaces ASCII/Unicode control and bidirectional-formatting characters with `?` before printing or writing `audit.log`. | Raw bytes inside `git cat-file` or external tools are unaffected. |
| Partial writes leaving corrupt packs, refs, or indices | New packs, indices, refs, witnesses, and legacy maps are written to temp files and installed via atomic `rename`. | Local hot paths (`B3Pack`, `B3Index`, refs) do not call `fsync` before rename, so a sudden power loss can leave a missing or unpersisted file. |
| Malformed binary pack, index, wire bundle, witness, or SHA-1 map | Hand-written bounds checks and trailing BLAKE3 checksums on every binary format. | None of the five binary parsers has been fuzz-tested yet. |

## Planted-fault controls (`tools/controls.py`)

`tools/controls.py` copies the repository to a temporary directory, disables one check at a time, and requires `cargo nextest run --locked` to fail (exit code 100 with a failing test) for each of the 12 planted faults:

1. `stage1_skip_bolt_tree_compare` (`src/overlay.rs`) — disables `bolt-tree` mismatch check.
2. `stage1_skip_bolt_parent_compare` (`src/overlay.rs`) — disables `bolt-parent` mismatch check.
3. `stage3_ignore_missing_error_policy` (`src/overlay.rs`) — ignores `bolt.missing = error`.
4. `stage3_ignore_malformed_ref_tx_line` (`src/overlay.rs`) — skips malformed `reference-transaction` stdin lines.
5. `stage3_disable_no_shallow_enforcement` (`src/overlay.rs`) — ignores `--no-shallow` in `git bolt check`.
6. `stage3_allow_conflicting_expect_pin` (`src/overlay.rs`) — lets `--expect` silently override a conflicting `+blake3-` refname pin.
7. `stage4_skip_b3pack_chunk_check` (`src/b3_store/pack.rs`) — skips per-chunk hash check in `audit_pack`.
8. `stage4_skip_b3pack_object_oid_check` (`src/b3_store/pack.rs`) — skips per-object ID check in `audit_pack`.
9. `stage4_skip_b3wire_chunk_verify` (`src/b3_store/wire.rs`) — skips chunk verification when receiving `b3-wire`.
10. `stage4_skip_b3index_checksum` (`src/b3_store/index.rs`) — skips `B3Index` BLAKE3 checksum check.
11. `stage4_skip_legacy_map_checksum` (`src/b3_store/audit.rs`) — skips `legacy-sha1.map` BLAKE3 checksum check.
12. `stage4_skip_audit_log_tamper_check` (`src/b3_store/audit.rs`) — skips `audit.log` per-entry hash check.

Limit: these 12 controls confirm that our main security checks are exercised by the four integration tests; they are not exhaustive mutation testing across every branch.

## Tested platforms and CI

- Local development and benchmarks: macOS on Apple Silicon (`Darwin arm64`), Git 2.56.1.
- CI (`.github/workflows/ci.yml`): GitHub Actions `ubuntu-latest` (`x86_64` Linux), running `python3 tools/land.py --skip-clean-check`.
- Windows: untested.

## Reproducing checks locally

Prerequisites: Rust stable toolchain, `cargo-nextest`, Python 3, and Git 2.56+.

`tools/land.py` is a check-only gate (it never modifies git branches or pushes):

```sh
python3 tools/land.py --skip-clean-check   # check uncommitted changes
python3 tools/land.py                      # check a clean committed working tree
```

It runs `cargo fetch --locked`, `cargo fmt -- --check`, `tools/counts.py`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo doc --no-deps --locked` with `RUSTDOCFLAGS="-D warnings"`, `cargo nextest run --locked`, `cargo test --doc --locked`, and `tools/controls.py`.

## Not yet done

- No human security or code audit.
- No fuzz testing of the five binary parsers (`B3Pack`, `B3Index`, `legacy-sha1.map`, `BOLTWIT1`, `b3-wire`) or the Git commit/tree/tag parsers.
- No mutation testing (`cargo-mutants`) run yet.
- No independent reference implementation cross-checking `SPEC.md` test vectors.
- No scale testing beyond 128 MiB / 300 commits.
