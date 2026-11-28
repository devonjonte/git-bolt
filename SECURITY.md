# Security

> **Pre-1.0 — Experimental & Unsupported.** `git-bolt` (`v0.5.0`) is under active development; formats and CLI flags may change before 1.0, and **no independent human cryptographic audit has been performed**. Do not rely on `git-bolt` to protect high-value assets yet.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's private vulnerability reporting for this repository rather than opening a public issue. Include the exact commit, platform, and smallest reproducing input or repository.

## Security Model & Boundaries

- **Stages 1–3 (overlay on stock Git):** `git-bolt` binds commit trees and parent history using BLAKE3-256 (`blake3-servil-core = "=0.11.0"`, strictly single-threaded) and verifies incoming refs in Git's `reference-transaction` hook (`prepared` phase, strictly read-only) using fresh memory-only digest maps. Every stock Git subprocess passes `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`, and enforces a 64 MiB metadata read cap and 4,096 tree-depth / cycle limit.
- **Stage 4 (`b3-only` mode):** `src/b3_store/` contains zero SHA-1 hashing code and zero external process invocations (enforced structurally by `tools/counts.py`). Legacy stock Git fails closed immediately on `extensions.objectFormat = blake3`. Every `B3Pack`, `b3-wire` bundle, `B3Index`, `legacy-sha1.map`, detached witness, and `audit.log` entry is BLAKE3-authenticated.
- **Authorship vs. Integrity:** `git-bolt` protects **content and history integrity** with BLAKE3 (and records tamper-evident ref provenance in `audit.log`). It does **not** verify cryptographic author signatures itself; keep using GPG/SSH signatures alongside Stages 1–3, or pair with the separate optional post-quantum [`git-signet`](https://github.com/jasonhadler25/git-signet) companion crate (`BLINCS-48-X`) when you also need post-quantum authorship authentication.
