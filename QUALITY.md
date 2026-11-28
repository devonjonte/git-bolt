# Quality & Verification (`git-bolt`)

`git-bolt` depends on **one** runtime crate (`blake3-servil-core = "=0.11.0"`, 3 total entries in `Cargo.lock`) and enforces:

- **Memory safety & strict lints:** `#![forbid(unsafe_code)]`, `unused_must_use = "deny"`, `unreachable_patterns = "deny"`, `clippy::cast_possible_truncation = "deny"`, `cast_sign_loss = "deny"`, `cast_possible_wrap = "deny"`, zero `Drop` implementations, zero `debug_assert!`s.
- **Stage 4 zero-SHA-1 isolation (`tools/counts.py`):** Structurally verifies that `src/b3_store/` contains zero references to `crate::git`, `crate::overlay`, or `std::process::Command` (self-tested with 5 planted violations, including under `python3 -O`).
- **Process-isolated tests (`cargo-nextest`):** Integration tests (`tests/integration.rs`) cover canonical tree/commit/tag roundtrips, Stages 1–3 invisible overlay + policy + tamper detection, deterministic Stage 3 → Stage 4 cutover + fail-closed legacy Git verification + exact `b3_commit` parity + `legacy-sha1.map` lookup + native Stage 4 daily workflow + chunk-verified `b3-wire` clone/fetch/push + 1-bit pack flip chunk pinpointing + `quarantine` + `repair` + `B3Index`/`legacy-sha1.map`/`audit.log` tamper detection.
- **12 planted-fault controls (`tools/controls.py`):** Runs 12 targeted security fault injections (6 in Stages 1–3, 6 in Stage 4 `b3-only`) inside a disposable temporary copy and requires all 12 to fail tests cleanly.

## Reproduction

```sh
python3 tools/land.py
```
