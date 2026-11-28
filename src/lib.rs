//! `git-bolt` — transparent BLAKE3 integrity overlay for stock Git (pre-1.0 experimental).
//!
//! Adds extra `bolt-tree`, `bolt-parent`, and `bolt-gitlink` BLAKE3 headers to commits via native
//! Git 2.56+ config hooks (`hook.bolt-*`, leaving `core.hooksPath` untouched) and verifies
//! incoming commits on fetch against a SHA-1-free canonical object model (`src/canonical.rs`).

#![forbid(unsafe_code)]

pub mod canonical;
pub mod git;
pub mod hex;
pub mod overlay;
