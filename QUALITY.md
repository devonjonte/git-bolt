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
- `clippy::cast_possible_truncation = "deny"`, `clippy::cast_sign_loss = "deny"`, and `clippy::cast_possible_wrap = "deny"`: forbid silent narrowing or sign-changing integer casts (`as`) when parsing sizes and counts, forcing explicit `try_from` conversions.

Limit: these lints do not prevent panics from `.unwrap()` on impossible-looking invariants or out-of-memory aborts on huge inputs.

### Shipped-code safety counts (`tools/counts.py`)

Run by `tools/land.py` and CI (not by `cargo build`). It strips comments, strings, and `#[cfg(test)]` blocks from `src/**/*.rs` and enforces zero count for:

- `unsafe_blocks`: matches `Cargo.toml`'s forbid rule across shipped files.
- `debug_asserts`: invariants worth checking must run in release builds too, not vanish when compiled with `--release`.
- `truncation_allows`: prevents local `#[allow(clippy::cast_possible_truncation)]` overrides.
- `drop_impls`: keeps teardown crash-only, relying on OS process/pipe cleanup rather than custom `Drop` handlers.

`tools/counts.py --self-test` verifies that four planted violations are caught. The script raises `RuntimeError` explicitly rather than relying on Python `assert`, which `python3 -O` strips.

## Hazards, protections, and limits

| Hazard | Protection in 0.5.0 | What remains outside it |
|---|---|---|
| Repository redirects `git cat-file` via replace refs or lazy promisor fetches | Every Git subprocess sets `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. | Malicious `.git/config` hooks or a compromised `git` binary on `PATH` are outside scope. |
| Poisoned on-disk digest cache | Verification uses a fresh, memory-only map per run and never reads cached digests from disk. | Costs extra hashing time on every hook invocation (~61 ms on a 50-commit repo, ~108 ms on a 64 MiB repo). |
| Oversized metadata object or hook stdin causes unbounded allocation | Metadata reads (`tree`, `commit`, `tag`) and hook stdin are capped at 64 MiB; larger inputs return an error. | Streaming blobs are hashed in 16 KiB chunks, but very large single trees under 64 MiB can still allocate several times their raw size when parsed. |
| Deeply nested or cyclic trees exhaust the stack | Tree walks are iterative with a hard depth limit of 4,096; tag peeling stops at depth 64 and rejects cycles. | Extremely wide single directories (millions of entries) can still consume substantial RAM. |
| Terminal escape or bidi-override injection from ref names | `sanitize_for_tty` replaces ASCII/Unicode control and bidirectional-formatting characters with `?` before printing. | Raw bytes printed by stock `git` itself are unaffected. |
| Malformed Git tree, commit, tag, or `reference-transaction` inputs | Strict parsers rejecting invalid modes, unsorted/duplicate tree entries, uppercase hex, and malformed transaction lines. | None of the parsers has been fuzz-tested yet. |

## Planted-fault controls (`tools/controls.py`)

`tools/controls.py` copies the repository to a temporary directory, disables one check at a time, and requires `cargo nextest run --locked` to fail (exit code 100 with a failing test) for each of the 6 planted faults:

1. `skip_bolt_tree_compare` (`src/overlay.rs`) — disables `bolt-tree` mismatch check.
2. `skip_bolt_parent_compare` (`src/overlay.rs`) — disables `bolt-parent` mismatch check.
3. `ignore_missing_error_policy` (`src/overlay.rs`) — ignores `bolt.missing = error`.
4. `ignore_malformed_ref_tx_line` (`src/overlay.rs`) — skips malformed `reference-transaction` stdin lines.
5. `disable_no_shallow_enforcement` (`src/overlay.rs`) — ignores `--no-shallow` in `git bolt check`.
6. `allow_conflicting_expect_pin` (`src/overlay.rs`) — lets `--expect` silently override a conflicting `+blake3-` refname pin.

Limit: these 6 controls confirm that the core verification checks are exercised by integration tests; they are not exhaustive mutation testing across every branch.

## Tested platforms and CI

- Local development: macOS on Apple Silicon (`Darwin arm64`), Git 2.56.1.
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
- No fuzz testing of the commit, tree, tag, or `reference-transaction` parsers.
- No mutation testing (`cargo-mutants`) run yet.
- No independent reference implementation cross-checking `SPEC.md` test vectors.
