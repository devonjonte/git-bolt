//! `git-bolt` (`bolt`) — frictionless BLAKE3 protection, diagnostics, remediation, and pure-BLAKE3
//! acceleration for Git across a clean 4-stage upgrade ladder (pre-1.0 experimental).
//!
//! - **Stages 1–3 (overlay on stock Git):** invisible `bolt-tree`/`bolt-parent`/`bolt-gitlink`
//!   BLAKE3 headers, silent verification, adoption coverage checks, and `bolt.missing = error`.
//! - **Stage 4 (`b3-only` mode):** pure BLAKE3 engine (`src/b3_store/`) with zero SHA-1 hashing,
//!   64 KiB chunk-verified `B3Pack` storage, `B3Index`, hash-chained `audit.log`, read-only
//!   `legacy-sha1.map`, chunk-pinpointing `fsck`, forensic `quarantine`, and surgical mirror `repair`.

#![forbid(unsafe_code)]

pub mod b3_store;
pub mod canonical;
pub mod git;
pub mod hex;
pub mod overlay;
pub mod upgrade;
