# Contributing to `git-bolt`

## Running the full landing gate

```sh
cargo fmt -- --check
python3 tools/counts.py
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo nextest run --locked
cargo test --doc --locked
python3 tools/controls.py
python3 tools/land.py
```

All tests run under `cargo-nextest` (plain `cargo test` fails on the `aaa_require_nextest` sentinel). Keep `src/b3_store/` strictly free of `crate::git`, `crate::overlay`, and external process invocations (`tools/counts.py` enforces this automatically).
