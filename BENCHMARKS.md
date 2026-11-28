# `git-bolt` Benchmarks: Standard Git (`SHA1DC`) vs. `git-bolt` Stage 4 (`b3-only`)

Measured on Apple M6 (`Darwin arm64`, macOS 27.2.0) comparing:
- **Baseline:** Stock `git version 2.56.1` (`SHA1DC` + zlib)
- **Target:** `git-bolt 0.5.0` Stage 4 `b3-only` mode (pure `src/b3_store/`, strictly single-threaded `blake3-servil-core = "=0.11.0"`, `CODEC_RAW = 0`, zero SHA-1 code, zero stock `git` subprocesses)

Reproduce anytime with:

```sh
python3 tools/bench.py
```

---

## Workload A: Real Rust Repository (`signet` — `47` commits, `846` objects)

- **One-time Stage 3 → Stage 4 cutover (`git bolt upgrade --b3-only`):** `65.3 ms`
- **`.git` storage size:** `git = 1.02 MiB` (zlib + delta) vs. `bolt = 6.50 MiB` (`CODEC_RAW = 0`, uncompressed; `CODEC_ZSTD = 1` reserved in `SPEC.md`)

| Operation | Stock Git (`SHA1DC`) | `git-bolt` Stage 4 (`b3-only`) | Speedup |
|---|---:|---:|---:|
| `status` (clean working tree) | `4.02 ms` | **`2.52 ms`** | **`1.59×`** |
| `log -n 40` | `3.90 ms` | **`1.98 ms`** | **`1.97×`** |
| `fsck --full` (full integrity audit) | `30.68 ms` | **`8.98 ms`** | **`3.42×`** |
| `clone` (`file://` wire + verify + checkout) | `40.38 ms` | **`19.91 ms`** | **`2.03×`** |
| `add + commit` (`4 KiB` source edit) | `13.01 ms` | **`5.00 ms`** | **`2.60×`** |

---

## Workload B: `64 MiB` Mixed Repository (`1,000` `.rs` files + `32 × 2 MiB` binary assets)

| Operation | Stock Git (`SHA1DC`) | `git-bolt` Stage 4 (`b3-only`) | Speedup |
|---|---:|---:|---:|
| `init + add + commit` (`64 MiB`, `1,032` files) | `1,225.46 ms` | **`79.13 ms`** | **`15.49×`** |
| `status` (clean, `1,032` tracked files) | `4.87 ms` | `4.98 ms` | `0.98×` *(stat-bound tie)* |
| `status` (same-size dirty `2 MiB` file re-hashed) | `7.52 ms` | **`5.30 ms`** | **`1.42×`** |
| `fsck --full` (`64 MiB` mixed repo) | `193.66 ms` | **`31.77 ms`** | **`6.09×`** |
| `clone` (`file://` wire + verify + checkout) | `295.41 ms` | **`150.31 ms`** | **`1.97×`** |
| `add + commit` (`16 MiB` binary blob) | `275.42 ms` | **`18.71 ms`** | **`14.72×`** |

---

## Workload C: `128 MiB` Binary Asset Repository (`16 × 8 MiB` random blobs)

| Operation | Stock Git (`SHA1DC`) | `git-bolt` Stage 4 (`b3-only`) | Throughput (`git` vs. `bolt`) | Speedup |
|---|---:|---:|---:|---:|
| `init + add + commit` (`128 MiB`) | `1,886.94 ms` | **`103.47 ms`** | `68` vs. **`1,237 MB/s`** | **`18.24×`** |
| `fsck --full` (`128 MiB` audit) | `367.06 ms` | **`57.59 ms`** | `349` vs. **`2,223 MB/s`** | **`6.37×`** |
| `clone` (`128 MiB` wire + verify + checkout) | `444.46 ms` | **`159.82 ms`** | `288` vs. **`801 MB/s`** | **`2.78×`** |

---

## Workload D: Deep History (`300` Sequential Commits) & Stage 1 Overlay Cost

| Operation | Stock Git (`SHA1DC`) | `git-bolt` Stage 4 (`b3-only`) | Speedup |
|---|---:|---:|---:|
| `log -n 300` (history walk) | `4.38 ms` | **`2.67 ms`** | **`1.64×`** |
| `fsck --full` (`300` commits, `900` objects) | `15.09 ms` | **`10.04 ms`** | **`1.50×`** |

- **Stage 1 invisible overlay per-commit cost** (stock Git + `post-commit` BLAKE3 hook on `signet` repo, running both `SHA1DC` and BLAKE3 before Stage 4 cutover): `plain git = 10.55 ms` vs. `git + bolt-hook = 72.95 ms` (`+62.40 ms` per commit, mostly spawning stock `git` subprocesses + reading tree via `cat-file`; disappears completely upon Stage 4 cutover!).

---

## Honest Notes & Caveats

1. **Compression trade-off (`CODEC_RAW = 0`):** Stage 4 `B3Pack` v1 currently stores raw objects (`CODEC_RAW = 0`) to keep `git-bolt` pure `#![forbid(unsafe_code)]` Rust with **1 runtime dependency** (`blake3-servil-core`). That avoids zlib CPU cost completely (driving part of the `15–18×` ingest speedup on incompressible/mixed blobs alongside replacing `SHA1DC` with BLAKE3), while increasing `.git` size on highly compressible source history (`6.50 MiB` vs. `1.02 MiB` on `signet`). Adding `CODEC_ZSTD = 1` (reserved in `SPEC.md`) for text/source objects is the next natural step for bandwidth- and disk-constrained repos.
2. **Real wire transport:** `clone` uses `git clone file://...` for stock Git so both tools execute real pack serialization, object verification (`index-pack` / `SHA1DC` vs. `b3-wire` 64 KiB chunk BLAKE3 verification), and full working-tree checkout.
3. **Single-threaded:** All `git-bolt` hashing runs strictly on the calling thread (`blake3-servil-core`); stock Git may spawn pack/index worker threads internally.
