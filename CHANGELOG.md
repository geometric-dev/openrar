# Changelog

All notable changes to OpenRAR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **Solid RAR5 archives starting with an empty file now decode:** `Decompressor50`
  no longer skips reading a member's block header and Huffman tables when its
  unpacked size is zero, so continuation members that clear `table_present`
  inherit the tables carried by an empty leading (or intermediate) member.
  Empty members with corrupt block headers or table descriptions are now
  rejected instead of silently succeeding.

## [2.4.2] - 2026-11-14

### Performance

- **Short-match decode is up to 19% faster:** the two-phase applier now
  copies 8 bytes for matches up to 8 bytes and 16 bytes for 9–16-byte
  matches when the wider store cannot overlap the source, with the byte
  copy kept for overlap, ring wrap, zero-fill and the full-ring alias.
  On a quiet 128 MiB text corpus at `-mt4`, applier work fell 19.4% and
  test wall time 17.7% (median of five pairs; range 14.5–21.9%).
- **Unfiltered spans skip the filter-queue cadence test:** a no-filter
  flush threshold cuts a further 2.4% of applier time (1.7% wall, median
  of five quiet pairs). The release guard, `-mt1` parity, zeros/binary,
  release tests and ASan are green.

## [2.4.1] - 2026-11-14

### Security

- **Extraction temporaries are private until committed (SEC-TEMP-MODE):** the
  data temporary used for every extracted file is now created `0600` on POSIX
  instead of `0644`. The member's final mode — the sanitized archived POSIX mode,
  or the previous `0644`-bounded-by-umask default when the archive carries none —
  is applied to the open temp handle immediately before the commit rename, so a
  private member is never observable as world-readable for the duration of its
  extraction. `--preserve-suid`, the umask contract and xattr restoration are
  unchanged; Windows keeps its inherited DACL. Covered by
  `extraction_atomic_tests::test_temp_mode_private_then_final`.

## [2.4.0] - 2026-11-13

First tagged release since 2.1.0. The version stamps 2.2.0 and 2.3.0 were written
into the tree but never tagged or published, so this release **contains everything
described in those two sections below** plus the stabilization work listed here.

### Added

- **Closed ISA dispatch table for PE, ELF and fat Mach-O:** every container is
dispatched explicitly by machine type instead of falling through to the x86 E8
density scan — general ELF machines, 64-bit fat Mach-O headers, ARM64X, CHPE_X86,
and fat binaries whose first slice was x86. Fat headers are validated across all
slices, and Java `.class` files sharing `0xCAFEBABE` are told apart by the arch
count, header size and slice ranges. `OPENRAR_FILTER_DIAG=1` prints each dispatch
decision (and every unrecognised machine) to stderr.
- **RAR5 header-body fuzz harness:** `tests/fuzz/fuzz_header.cpp` feeds header
bodies straight into the parsers, so mutations are not rejected by the CRC32 gate
before reaching the code under test. Wired into the nightly workflow's build-assert
loop and its `-runs=2000` ctest entry. The campaign's coverage counters went from
65 to 2,807 once SanitizerCoverage was applied to the library itself.
- **MSVC AddressSanitizer CI leg (`windows-asan`):** RelWithDebInfo build with
`-DOPENRAR_SANITIZE=address`, the runtime DLL put on `PATH` explicitly (MSVC links
`clang_rt.asan_dynamic-x86_64.dll` but does not copy it next to the executable),
JUnit aggregate and artifact upload. 52/52 tests, zero ASan reports.
- **C5 real-object gates:** reproducible generated images, a pinned libcrypto
sample with real call sites, real PE objects linked from the pinned source, the
large-ARM64 recipe, and level-by-level size gates for each committed member.
- **PROBE-PREDICT diagnostic tool** (`tools/predict_probe.cpp`) with fixtures and
a decision record, plus `tools/prove_dispatch_parity.py` for the 30-cell dispatch
parity proof.
- **2026-11 code-quality review and architect walkthrough** (`docs/reviews/`),
including the sign-off with CI receipts.

### Changed

- **Analysis gate now covers Linux-only code.** Whole-tree widening/narrowing
sweep (110 implicit widenings, 34 narrowings, 39 files) with `core::KIB/MIB/GIB`
for size literals, and three checks re-enabled in `.clang-tidy`:
`bugprone-narrowing-conversions`,
`bugprone-implicit-widening-of-multiplication-result` and
`clang-analyzer-core.CallAndMessage`. The Ubuntu gate leg was previously blind to
81 findings in code MSVC never compiles (AVX-512 kernels, the GFNI self-test, the
seccomp BPF filter); it is now green over the Linux compile database.
- **Release guard corpora are pinned end to end.** `real_binary.bin` is pinned by
SHA-256 per platform (`REAL_BINARY_SHA256`), the same way the tag-derived corpora
were, and a baseline that is not the pinned release asset fails closed with the
reason and the remedy. `--allow-unpinned-corpus` exists only for the
roles-swapped diagnostic that proves the guard fires.
- **Regression guard executable allowances re-measured** against the corpus the
guard actually builds (the pinned release asset): +0.82/+0.67/+0.48/+0.30/+0.18%
at `-m1`…`-m5`. The previous 0.67/0.42/0.21/0.14/0.11 had been measured against a
v2.0.23 *built from source*, which is a different executable; rebuilding it
reproduces the old numbers to 0.01%, proving no encoder regressed.

### Fixed

- **The TSan leg could never link:** `libclang_rt.tsan_cxx` owns the global
`operator new`/`delete` so it can instrument them, and `allocation_tests.cpp`
defines the same thirteen symbols. The counting hooks are now compiled out under
TSan and the cases that assert counts skip with a message, as they already did
under MSVC iterator debugging. Detection needs `__has_feature(thread_sanitizer)`
as well as GCC's `__SANITIZE_THREAD__`.
- **`linux-arm64` build failed under `-Werror`:** the AVX2 hash reference in
`test_hash_range_avx2_parity` and the CPU feature handle are now scoped to the
blocks that use them, so non-x86 targets build clean.
- **`fuzz_rs16` could be driven into a 2.8 GB allocation** from a six-byte input:
shard counts the library accepts above 2048 are skipped in the harness (matching
the decoder path's existing cap), while configurations above `GF_SIZE` still run
because rejection allocates nothing. The recorded out-of-memory artifact replays
clean and the ASan ctest entry drops from 156 s to 2 s.
- **`tools/predict_probe.cpp`:** dropped a dead TIFF helper that gcc rejects,
which had kept the Ubuntu leg from ever reaching its build step.
- **`windows-asan` job pointed at `windows-latest`,** which now has Visual Studio 18
(2026) and cannot configure the `Visual Studio 17 2022` generator; pinned to
`windows-2022` like the workflow's other Windows legs.
- **Benchmark Pages setup** (the site is created when it does not exist) and the
C5 parity/UnRAR wiring against absolute binaries on the runner.

### Verification

- `CI Build & Test` run 43511659774 on this commit: every leg green — both ASan
legs, TSan, MSan (best effort), `linux-arm64`, macOS, both Ubuntu legs, three
Windows legs, UnRAR 7.20 interop, both release regression guards, SIMD validation
(native + Intel SDE AVX-512/GFNI), WASM, and the three SDK jobs.
- `Nightly Fuzzing & Sanitizers` run 43508225281: clean, `fuzz_rs16` completing
517,739 runs in 61 s at 369 MB peak RSS with leak detection on.

## [2.3.0] - 2026-11-08

### Added

- **Zero-allocation hot-path decompression architecture (Chunk 1 / W1):**
  - Proved zero dynamic heap allocations on hot-path decompression via `ScopedAllocTracker` in `tests/unit/allocation_tests.cpp` across unfiltered and steady-state filtered runs in `Decompressor50::decompress_internal` (`src/compress/decompressor50.cpp`).
  - Implemented lazy-commit virtual memory ring with Invariant I-15 safety margin in `WindowBuffer::init` and `WindowBuffer::grow` (`src/compress/decompressor50.cpp`), reserving `win_size + 64` address space while preserving logical geometry, and committing memory per 64 KiB granule as output arrives to prevent hostile-header memory exhaustion DoS.
  - Implemented bounded `FilterRing` in `src/compress/filters50.hpp` and `src/compress/filters50.cpp` (Invariant I-16), capping pending filter queue capacity at 65,536 entries (1.5 MiB maximum footprint) with fail-closed error mapping to `RAR_ERR_LIMIT_EXCEEDED` (`AllocationResult::LimitExceeded`).
  - Added residual stream staging via `StreamDecoder::reserve_staging` in `src/compress/stream_decoder.cpp`, hoisting callback creation and avoiding queue reallocations across block boundaries (M-08 Step 1.5).
- **Microarchitectural hardware acceleration and ISA recovery (Chunk 2 / W2):**
  - Implemented overlapping LZ wildcopy kernel with pattern doubling in `src/compress/arch/wildcopy_dispatch.hpp` dispatched through `core::get_cpu_features()`, accelerating `ApplyEngine::copy_match` in `src/compress/decompressor50.cpp` with 100% thread parity and bit-identical digests (Invariant I-1).
  - Implemented AVX2 8-wide batch hashing in `Compressor50::hash_range` (`src/compress/compressor50.cpp`) using `_mm256_mullo_epi32` vector multiplication with scalar fallback and C-07 big-endian guard.
  - Added BMI1 hardware bitfield extraction primitives in `src/compress/arch/bextr.hpp` with bit-exact parity testing against scalar implementations (`tests/unit/compress_tests.cpp`). Hot-path bit reader integration was refuted under empirical kill-gate profiling (out-of-line ABI call / uop latency regression) and excised to maintain peak throughput.
  - Implemented branchless monotonic conditional-move Huffman decoding in `HuffmanDecoder::decode` (`src/compress/decompressor50.hpp`), replacing prefix search loops with `cmov` sequences and eliminating branch misprediction stalls.
  - Added CPUID detection for BMI1 bitstream support in `src/core/cpu.cpp` and `src/core/cpu.hpp`.

### Changed

- **Greedy quality completion and architectural closure (Chunk 3 / W3):**
  - Formally evaluated and closed the §4.2 Machine-Code Cost-Aware Arbiter across all 4 reference binaries under $k=0$ (0 win decisions; $k \ge 1$ caused size regressions), and refuted Split Emission (H-22), Saved Heads (H-23), EWMA Effort Switching (H-24), and Rep3 Substitution (H-25).
  - Formally attributed residual machine-code compression gap relative to legacy forward-arrival parsing to entropy-coding dynamics and filter interaction, establishing complete closure of the greedy quality optimization arc.
- **Hardware Hypotheses Disposition:**
  - Evaluated and closed dual-chain match prefetching (H-21), GFNI half-width RS16 fold, and NEON pmull according to milestone kill gates and Rule G-9.


### Added

- **Bounded lazy probe and early success exit in Compressor50 (W2 throughput closure):**
  - Evaluates lazy matches at `cur_ + 1` with early exit upon finding the first candidate that meets `min_target + inc`. Because lazy search functions purely as a boolean deferral gate to emit a single literal, subsequent chain traversal is redundant.
  - Suppressed back-shift evaluation and token-pricing sweeps on lazy passes (`min_target > 0`), saving per-candidate band comparisons and hardware bit-scans for candidates never emitted.
  - Inlined branchless `length_increment` computation across `Compressor50` and eliminated dead distance-hurdle recalculations during lazy chain walks.
  - Recovered `-m5` synthetic word salad compression throughput to 0.68x–0.79x against the v2.0.23 baseline (holding 0.95x–1.04x on real source code).
  - Maintained 100% adherence to Invariant I-13 (zero size regressions across all 30 deterministic ratchet cells).

### Changed

- **Throughput floor in `tools/release_regression_guard.py`:**
  - Raised `SPEED_FLOOR_BY_METHOD[5]` from 0.60 to 0.65 (measured floor minus ~10%), closing the final W2 exit gate for v2.2.0.

### Removed

- **Forward-arrival parsing engine and dynamic pricing model:** Removed `evaluate_forward_arrival`, `init_empirical_prior`, `refresh_price_model`, struct PriceModel, price_literal, price_match, price_rep, price_slot257, and probe state from Compressor50. Greedy with lazy matching is now the sole parsing engine across all compression methods (-m1 through -m5).
- **Environment knobs:** Removed OPENRAR_NO_FORWARD_ARRIVAL, OPENRAR_EXPERIMENTAL_M1_DAG, OPENRAR_PRICE_ARM, and OPENRAR_NO_DYNAMIC_PRICE. Setting OPENRAR_ENABLE_FORWARD_ARRIVAL now emits a single deprecation warning on stderr from the CLI and is ignored by the library.
- **Obsolete tooling:** Retired `tools/blockceiling.cpp` and `tools/bench_m2_ablation.py`.

## [2.1.1] - 2026-11-05

Correction release. **Upgrade from 2.1.0**: that release shipped a compression-speed defect and
defaults that produced larger archives than 2.0.23 on real files.

### Fixed

- **Incompressible data was searched at every byte (`compressor50.cpp`).** The greedy parser capped
  its failure counter at `0x10000`, which is exactly where the search-skip mask `& 2047` is zero, so
  the skip never fired. On random data `-m5` ran at 0.35 MB/s (2.0.23: 6.4 MB/s); it now runs at
  19-23 MB/s. The same defect made the unit suite take 164 s (now 10 s).
- **Output was larger than 2.0.23 on real files.** 2.0.23 ran its earlier forward-arrival parser at
  every method; 2.1.0 replaced it, and its replacement was chosen from synthetic corpora (seeded word
  salad, tiled source, PRNG bytes), where it looked smaller. On real C++ source, tests, markdown and
  an x86-64 executable it was 0.4%-3% larger. Two changes fix that:
  - **Lazy matching is now on at `-m1` and `-m2`** (it was already on at `-m3`-`-m5`). Against 2.0.23:
    -0.05% to -0.98% on source, tests and markdown, +0.66% / +0.42% on the executable, and 1.4x-2.4x
    faster.
  - **`-m4` and `-m5` now use the greedy parser** (see Changed).

### Changed

- **Parser default:** the greedy parser at every method. The forward-arrival parser stays available
  with `OPENRAR_ENABLE_FORWARD_ARRIVAL=1`. Against 2.0.23 at `-m3`-`-m5`: 0.9%-2.0% smaller on
  source, tests and markdown, 1.7%-23% smaller on a sample of XML, JSON, HTML, JS, log and text files
  from outside this repository, and between 1.0% smaller and 0.9% larger on executables (Windows
  DLLs and PE, Linux ELF).
- **Known losses against 2.0.23, now explicit in the release guard:** seeded word-salad text at
  `-m4`/`-m5` (+0.31% / +1.25%), the word-salad third of the big24 corpus at `-m5` (+0.10%), the
  executable at every method (+0.10% to +0.66% for the Windows PE, +0.22% to +0.90% for a Linux
  ELF), and `src/` compressed non-solid at `-m1` (+0.21%).
  Solid and non-solid directory trees are otherwise 0.17%-1.9% smaller.
- **Speed vs 2.0.23 (same machine, noisy):** 1.4x-3.6x faster at `-m1` to `-m3`. At `-m4`/`-m5` real
  files run at 0.85x-0.95x and word-salad text at 0.63x-0.70x (the guard floor is 0.55x); big24 is
  0.95x and random data 2.9x.
- **Forward-arrival run fast-path** now fires only for runs of 258 bytes or more.
- **`OPENRAR_PRICE_ARM`:** unset, empty or unrecognised values mean the shipped Arm B. The library no
  longer calls `exit()` on a bad value; the CLI rejects an unrecognised value with exit code 7.
- `tools/release_regression_guard.py` now includes real-content corpora (the `src/`, `tests/` and
  `docs/` trees at tag v2.0.23, and the baseline executable). Synthetic corpora alone passed a build
  that was 2-3% larger than 2.0.23 on every real file.
- New research probe `blockceiling` (per-block greedy vs forward-arrival ceiling). It measured that
  choosing the parser per block gains under 1 KB beyond what the region already decides, so per-block
  selection was not built.

### Not delivered

- The 2.1.0 ratio targets (15 KiB smaller at `-m3`, 25 KiB smaller at `-m5` on the big24 corpus) were
  **not met** and are retired as written (plan section 10, item 11): measured 10.3 KiB smaller at
  `-m3` and 10.2 KiB larger at `-m5`, the latter because the word-salad third of big24 favours the
  parser that no longer ships by default. Real files got 1%-2% smaller.

### Verification infrastructure

- `tools/release_regression_guard.py`: fail-closed comparison against the 2.0.23 release binary
  (size, speed, zero-run bound, integrity, determinism, alternate-parser round trips). New CI job
  `release-regression-guard`; `release-assets` depends on it.
- `refcap_fail_closed` CTest: `OPENRAR_REFCAP=1` must make the golden gates exit 2. The harness now
  takes the cross-compiling emulator prefix, so the ARM64 leg launches the child through QEMU instead
  of failing with `ENOEXEC` (exit 255).
- Interop manifest grew from 30 to 55 stages and now includes the non-default parser at every method.
- `tools/provision_unrar.sh`: fixed the download URL and SHA-256 pin (it failed on every run).
- Rewrote unit tests that could not fail (NT-04, 06, 15, 16, 17, 18, 20, BT-03, BT-06); added a lint
  rule against `REQUIRE(&obj != nullptr)`.
- `big24.bin` is now generated from the `src/` tree at tag `v2.0.23` instead of the working tree.
- NT-21 pins lazy matching on at every method and checks that `-m1`/`-m2` streaming output is
  byte-identical to one-shot output (NT-03 only covered `-m3`).
- The 55-stage UnRAR 7.20 interop run and 43 further real-file cells (four real corpora at every
  method, `-mt1` and `-mt4`, plus solid trees) decode byte-identically.
- The release guard also holds every deterministic cell to a ratchet (the sizes this release
  produces), pins the SHA-256 of every corpus, and fails if a corpus does not regenerate to its pin.
  The pins exposed that the `mixed16.bin` used for earlier measurements was a stale file from an
  older recipe; every figure taken on it described data nobody else could regenerate.
- Run on Linux (Ubuntu 24.04, gcc 13, `-Werror`) against the pinned v2.0.23 Linux release asset:
  guard passes (sizes equal Windows to within a constant 8 B of container overhead), the 55-stage
  UnRAR 7.20 interop harness passes, CTest 56/56, clang-format 18 clean.

## [2.1.0] - 2026-11-04

> **Superseded by 2.1.1.** The defaults and results described below did not hold up under
> measurement: `-m5` ran the forward-arrival parser by default and was larger than 2.0.23 on the
> big24 corpus, and incompressible data compressed up to 18x slower than in 2.0.23. The price-model
> arms are A (static prior), B (per-block measured), C (mid-block refresh) and U (uniform), not the
> list given here; Arms A and C are both worse than B.

### Forward-Arrival DAG Parser (v2.1.0)

- **Forward-Arrival Optimal Parsing Engine (`compressor50.cpp`, `compressor50.hpp`):**
  - Implemented a forward-arrival dynamic-programming parser that evaluates match, rep, and literal edges across a sliding horizon of up to 16 positions, selecting minimum-cost token sequences for `-m5` compression.
  - Single decision site in `Compressor50::init_match_params()` controls per-method enablement: `-m5` enabled by default; `-m1` through `-m4` permanently off. Runtime override via `OPENRAR_NO_FORWARD_ARRIVAL=1`.
  - Saturating `DP_INF` arithmetic guards prevent cost overflow in arrival-node accumulation.

### Price Model Ablation & Selection (v2.1.0)

- **4-Arm Price Model Ablation (`tools/bench_m2_ablation.py`):**
  - Evaluated four pricing strategies: Arm A (uniform slot costs), Arm B (per-block measured Huffman code lengths), Arm C (byte-entropy Shannon estimate), and Arm D (static frequency table).
  - Selected Arm B as the shipped default for optimal size/throughput balance. Arms A and C available via `OPENRAR_PRICE_ARM=A|C`.
  - All price arithmetic uses 8.8 fixed-point integers; no floating point on any code path.
- **Coordinate Lower-Bound Clamp (`compressor50.cpp`):**
  - Added `pos_base_` lower-bound clamp to the M2 sample window, preventing reads below the rebased position after `slide_window()`.

### Slot 257 Multi-Hop Propagation (v2.1.0)

- **Multi-Hop Slot 257 Through Predecessor Rep0 Context (`compressor50.cpp`):**
  - Separated Slot 257 evaluation from the rep-propagation loop, allowing independent firing when a predecessor establishes compatible Rep0 context.
  - Enforced distance hurdle before match candidate scans; maintained wire-legal admission floors.

### Decaying fail_count_ & Run-Guard Improvements (v2.1.0)

- **Smooth Multi-Tiered fail_count_ Decay (`compressor50.cpp`):**
  - Implemented length-proportional decay preventing search starvation on mixed data.
  - Capped `fail_count_` at `0x10000` to bound growth. Applied consistently across forward-arrival and greedy paths.
  - Random-data throughput improved to 12.29x greedy baseline due to rapid skip recovery.
- **Zero-Run Invariant Restoration:**
  - Restored `zeros8.bin -m5` compressed size to 587 B (matching greedy baseline), fixing a run-guard exclusion regression.

### Quality & Verification Infrastructure (v2.1.0)

- **Dual-Baseline Fingerprinted Census (`tools/bench_m0_census.py`):**
  - Schema v2 census harness measuring both greedy same-commit and external v2.0.23 release binary across all canonical corpora (zeros8, random8, text8, mixed16, big24).
- **Interop Reference Verification (`tools/interop_reference.py`):**
  - 30-stage manifest verified under UnRAR 7.20 oracle. Gate G1: 30/30 pass.
- **108/108 Unit Tests (`tests/unit/compress_tests.cpp`):**
  - Full behavioral (BT-01..BT-06) and negative (NT-01..NT-16) test suites covering round-trip integrity, determinism, streaming parity, price model bounds, filter boundaries, fail_count_ decay, refcap guards, sample memory bounds, and stale chain rejection.
- **Static Analysis (Clang-Tidy LLVM 22.1.3):** Zero memory leaks, zero bounds violations, zero undefined behavior findings on all modified code.


## [2.0.23] - 2026-11-02

### Security & Decompression Bomb Protection (v2.0.23)

- **Default Stream Cap Protection (`decompressor50.cpp`, `decompressor50.hpp`):**
  - Enforced `DEFAULT_STREAM_CAP` (512 MiB native / 128 MiB 32-bit/WASM) across all unbounded `decompress_to_vector` and `StreamDecoder` entry points (Finding F1).
  - Thwarts memory-exhaustion attacks exploiting Slot 257 run-continuation amplification (1 bit → 4100 bytes).
- **BufferArchive Stateless Extraction Ceilings (`buffer_archive.cpp`):**
  - Enforced `HARD_MEMBER_CAP` and `MAX_TOTAL_OUTPUT` non-disableable safety floors (64 GiB native / 2 GiB 32-bit/WASM) in `BufferArchive`, bounding stateless extraction and requiring explicit caller budgets via `RarExtractionLimits` (Findings P0-1, P0-2).
- **Parallel Timeline & Prescan Memory Budgeting (`decompressor50.cpp`):**
  - Deduplicated identical Huffman table descriptions across block boundaries in `prescan_member` and enforced `PRESCAN_MAX_DESCRIPTIONS` (16384), preventing memory amplification from adversarial 3-byte block headers (Finding F2).
  - Added `std::bad_alloc` exception handling in `ParallelDecoder` with graceful fallback to sequential decoding.
- **Archive Comment Length & Truncation Clamping (`dll_api.cpp`):**
  - Bound archive comment decoding to `MAX_COMMENT_PAYLOAD` (16 MiB) with checked integer conversions, eliminating memory exhaustion and 32-bit integer truncation (Finding F6).
- **Checksum Verification Enforcement (`archive_reader.cpp`):**
  - Fixed checksum validation bypass in `ArchiveReader::test_entry` where clearing `FHFL_CRC32` allowed corrupt payloads to pass integrity verification (Finding P1-01).

### Bounded Public C ABI & Direct-to-Disk Extraction (v2.0.23)

- **Stateless Extraction Limits API (`openrar_dll.h`, `dll_api.cpp`):**
  - Added bounded public C ABI exports (`openrar_archive_extract_to_buffer_bounded`, `openrar_archive_extract_to_file_bounded`, `openrar_decompress_buffer_bounded`) accepting explicit `RarExtractionLimits`.
  - Exported ABI feature bit 19: `OPENRAR_ABI_FEATURE_STATELESS_LIMITS`.
  - Implemented direct-to-disk streaming file extraction with atomic rollback and temporary file unlinking upon limit breach.

### Static Analysis & Toolchain Security Hardening (v2.0.23)

- **Comprehensive Clang-Tidy Static Analysis Enforcement (`.clang-tidy`, `tools/clang_tidy_check.sh`):**
  - Expanded static analysis across `bugprone-*`, `cert-*`, `clang-analyzer-*`, `performance-*`, and `misc-*` while maintaining strict naming enforcement.
  - Remediated all 70 source files across `src/` to achieve a 100% clean scan (0 warnings, 0 errors).
- **Compiler, Standard Library & Linker Defense-in-Depth (`cmake/openrar_flags.cmake`):**
  - Introduced `OPENRAR_HARDENED` option (enabled by default for native targets).
  - **MSVC**: Enabled `/GS`, `/EHsc`, Control Flow Guard (`/guard:cf`), `/DYNAMICBASE`, `/NXCOMPAT`, `/HIGHENTROPYVA`, and `/CETCOMPAT` (Intel CET on x64).
  - **GCC / Clang**: Enabled standard library bounds assertions (`-D_GLIBCXX_ASSERTIONS`, `-D_LIBCPP_HARDENING_MODE_FAST`), `-D_FORTIFY_SOURCE=3` (Release), stack canary (`-fstack-protector-strong`), Linux stack-clash protection (`-fstack-clash-protection`), control-flow integrity (`-fcf-protection=full` / `-mbranch-protection=standard`), full RELRO, and non-executable stack (`-Wl,-z,noexecstack`).

### Concurrency, Bitstream & Core Fixes (v2.0.23)

- **CDC Bit-Vector Concurrency Data Race Fix (`cdc_chunker.cpp`):**
  - Replaced bit-packed `std::vector<bool>` in multi-threaded CDC slice workers with byte-addressed `std::vector<uint8_t>`, eliminating concurrent read-modify-write data races (Finding P1-02).
- **RFC 1951 / zlib Incomplete Dynamic Table Parity (`inflate.cpp`):**
  - Added support for legal RFC 1951 §3.2.7 single-code distance and literal/length trees in `Inflate`, eliminating false decompression errors on standard Deflate streams (Finding F3).
- **ILP32 / 32-bit Integer Overflow Protections (`compressor50.cpp`, `decompressor50.cpp`):**
  - Bounded window-sizing bit shifts (`shift < 30`) in `compress_buffer`, preventing non-terminating infinite loops on 32-bit architectures (Finding P0-3).
  - Widened distance to 64-bit prior to `+1` increment in `apply_span_records`, preventing 32-bit unsigned integer wrap (Finding F4).
- **Large Window Horizon Truncation Fix (`compressor50.hpp`):**
  - Promoted `ArrivalNode::token_dist` and `ForwardArrivalDecision::dist` from `uint32_t` to `size_t`, preventing match distance truncation for dictionary windows > 4 GiB (Finding P1-1).
- **Archive Header Validation Hardening (`archive_reader.cpp`, `header_reader.cpp`):**
  - Rejected empty-data members declaring non-zero size with `RAR_ERR_TRUNCATED` (Finding P1-2).
  - Verified stored method 0 unpacked size matches declared header `unp_size` (Finding P1-3).
  - Accelerated SFX candidate probe with O(1) header-type peek, preventing copy and CRC amplification (Finding P1-4).

### Cloud Benchmarking & Ecosystem Infrastructure (v2.0.23)

- **Cloud Benchmark Ingestion & Global Leaderboard (`openrar b --submit`):**
  - Added `--submit` and `--system=<desc>` flags to `openrar b` for direct submission to the live benchmark API on the official GitHub Pages hardware leaderboard (`https://geometric-dev.github.io/openrar/`).
  - Added hardware memory bandwidth tracking and dynamic markdown leaderboard generation (`BENCHMARKS.md`).
  - Strict privacy enforcement: completely purged submitter usernames across the CLI, payloads, and aggregator.

## [2.0.1] - 2026-10-31

### Security & Hardening (v2.0.1)

- **ZIP Symlink Preflight Deflate Bomb Mitigation (`foreign_zip.cpp`):**
  - Enforced a strict 4096-byte extraction ceiling and bounded streaming decompression in `ZipReader::preflight_cd_vs_lfh()`.
  - Aborts immediately on in-flight overflow, eliminating unbounded memory exhaustion (DoS) on hostile Deflate-compressed symlink targets.
- **Worker Thread Scope RAII Guard (`parallel_decode.cpp`):**
  - Added `ThreadScopeGuard` over parallel decode worker threads in `ParallelDecoder::decode_solid()`.
  - Guarantees thread joining and cancellation wakeup across all failure paths, preventing `std::terminate()` crashes from joinable `std::thread` destructors on corrupted streams or allocation exceptions.
- **Filter Thread-Local Allocation Exception Safety (`filters50.cpp`):**
  - Wrapped `delta_scratch()` dynamic resize and buffer trimming in exception-safe blocks with graceful `nullptr` error propagation across `Filters50::apply_delta` and `encode_delta`.

### Fixed & Robustness (v2.0.1)

- **BitReader Bitstream Desynchronization Resolution (`decompressor50.cpp`):**
  - Restructured `BitReader::consume_bits()` with an explicit multi-byte refill loop for requests > 56 bits.
  - Eliminated premature EOF/false truncation and bitstream desynchronization on block boundaries.
- **BitOutput Accumulator Masking (`compressor50.hpp`):**
  - Sanitized register state in `BitOutput::put_bits()` by masking residual bits upon 32-bit register drain.
  - Guarantees unpolluted state during byte alignment and multi-byte token serialization.
- **FastCDC Gear Hash History Window Invariant (`cdc_chunker.cpp`):**
  - Formally documented the 64-byte finite memory invariant of rolling gear hash `(h << 1) mod 2^64`, confirming mathematical equivalence between streaming accumulation and cut-window range hashing.

### Performance & Optimizations (v2.0.1)

- **Branchless AES-256 Inverse MixColumns (`aes256.cpp`):**
  - Replaced data-dependent bit-shift multiplication loops with constant-time branchless `xtime` evaluations.
  - Completely eliminated branch mispredictions in scalar decryption rounds and hardened against cache/branch timing side-channels.

### Signature v2.0 Platform Release Capabilities (v2.0.0 Rollup)

- **In-Memory Benchmark Suite (`openrar b`):**
  - Built-in multi-threaded benchmarking engine (`openrar b`) measuring throughput across text, binary, zeroes, and random corpora with thread scaling and memory bandwidth tracking.
- **Universal Structured JSON Output (`--json`):**
  - Full RFC 8259 structured output across archive listing (`openrar l --json`), testing (`openrar t --json`), inspection, and benchmarking.
- **Deep Forensics & Health Inspection (`openrar inspect`):**
  - Comprehensive archive inspection tool analyzing block types, compression headers, encryption flags, recovery sectors, and corrupted member boundaries.
- **Zero-Extraction In-Archive Structural Diff (`openrar diff`):**
  - High-performance zero-extraction diffing comparing two archives or archive versions without unpacking to disk.
- **Dedicated Cauchy RS16 Differential Recovery Fuzzer:**
  - Automated erasure-coding fuzzer validating GF(2^16) Cauchy reed-solomon reconstruction against differential SIMD (GFNI/AVX-512) oracles.
- **Frozen Public C ABI v2.0:**
  - Standardized stable C API (`openrar_dll.h`) frozen for the v2.x LTS line, featuring AVX2/AES-NI accelerated key scheduling and complete ABI verification tests.
- **Comprehensive Quality Assurance:**
  - 53/53 CTest test suites passing with 100% green status across all platforms, comprehensive sanitizer validation, and WinRAR 7.x dual-oracle interop.

## [1.60.0] - 2026-10-29

### Added

- **Parallel CDC Multi-Core Fingerprinting & Chunking Engine (Architecture Arc 2.4):**
  - **Multi-File Parallel CDC Fingerprint Dispatch:** Upgraded the archive creation CDC fingerprint pass in \src/cli/main.cpp\ from a single-threaded loop to concurrent batch worker dispatch via \core::ThreadPool\ and \core::parallel_for\, fully utilizing multi-core hardware (\-mt=N\) when indexing collections of files.
  - **Deterministic Index-Cap Linear Prefix Scan:** Implemented deterministic linear prefix scanning in natural queue order  \dots N-1$ on the main thread for \compress::cdc_fingerprint_cap()\ enforcement, guaranteeing 100% bit-exact bitstream invariance across thread counts (Invariant G-3).
  - **Thread Pool Reuse in \CdcChunker::chunk_parallel\:** Extended \CdcChunker::chunk_parallel\ signature to optionally accept \core::ThreadPool* pool = nullptr\. Submitted phase 1 slicing jobs directly to the existing pool, avoiding thread creation and destruction syscall overhead.
  - **Bounded Working Set & Zero Heap Allocations:** Maintained 1 MiB per-worker streaming buffers (\CdcStreamChunker\) with zero heap allocations on rolling Gear-hash and cut-set matching inner loops.
  - **Comprehensive Quality Gate:** 49/49 CTest suites passed (100% green), all 27 interop gate tracks passed (118.60s), and anchor lint clean (0 violations).

## [1.59.0] - 2026-10-29

### Added

- **Distance-Costed Hash-Chain Pruning & Rep-Code Horizon Expansion (Pillar 1 Completion):**
  - **Slot 257 Multi-Hop Horizon Propagation:** Extended Slot 257 (repeat last length at distance `OldDist[0]`) transitions throughout all forward-arrival lookahead horizon offsets $i \in [1, H_{eff}-1]$ under strict equality (`rep_len == arrival[i].last_len`), enabling optimal run-continuation chains across lookahead horizons with zero length/distance bit penalties.
  - **Distance-Costed Chain Hurdle:** Introduced distance-band hurdle calculation in `Compressor50::find_match_impl`. A distant candidate must overcome the higher distance-band extra-bit overhead ($inc_{cand} - inc_{best}$) before proceeding to costly SIMD match comparisons.
  - **Terminal-Byte Match Pre-Screening:** Fast scalar early-rejection check `buf_cand[req_len - 1] != buf_pos[req_len - 1]` rejecting chain candidates that cannot meet the hurdle before invoking SIMD vector match scanning.
  - **Diminishing Returns Early Break:** Deep chain searches for candidates beyond 1 MiB are early-terminated once a high-quality match ($\ge 32$ bytes) is established and $\ge 16$ candidates have been evaluated, eliminating futile long-distance walks.
  - **Strict Wire Admission Floor Enforcement:** Consolidated wire admission floor `len >= inc + min_match_` across `price_match()`, `evaluate_forward_arrival()`, and `find_match_impl()`, strictly preventing slot-0 length emissions across methods 1..5 in full compliance with Anti-Finding A-5 and the v1.33.1 T12 invariant.
  - **Zero-Heap Allocation Invariant:** Retained 100% stack-allocated structures across hot compression and parsing paths.
  - **Bitstream Verification & Invariant I-2 Re-Capture:** Updated `test_selection_reference` golden digests in `tests/unit/compress_tests.cpp` under `OPENRAR_REFCAP=1` with 100% round-trip decompression verification.
  - **Comprehensive Quality Gate:** 49/49 CTest test suites passing (100% green, 82/82 compression unit tests).

## [1.58.0] - 2026-10-29

### Added

- **Hardware-Accelerated BLAKE2sp SIMD Pipelines (Pillar 2 of v2.0 Charter):**
  - **AVX-512 16-Lane Vector Pipeline:** Created segregated translation unit `src/crypto/arch/blake2sp_avx512.cpp` compiled strictly with `/arch:AVX512` on MSVC x64 and AVX-512 target attributes on GCC/Clang, fulfilling OPT-E01 by preventing AVX-512 instruction leakage into baseline codegen. Employs 32 EVEX vector registers with 0 stack spills across all 10 mixing rounds and single-cycle native rotations (`_mm256_ror_epi32`).
  - **ARM NEON Dual-Pipeline Vector Engine:** Created `src/crypto/arch/blake2sp_neon.hpp` implementing dual quadword pipelines computing leaves 0..3 and 4..7 in parallel. Optimized with single-cycle `vrev32q_u16` 16-bit right rotation, 2-instruction shift-insert sequences (`vsliq_n_u32`/`vshrq_n_u32`), and 4x4 matrix transposition via `vtrnq_u32` + `vcombine_u32`.
  - **Multi-ISA Dynamic Runtime Dispatch:** Integrated automatic dispatch in `crypto::Blake2sp::update` selecting AVX-512, AVX2, NEON, or portable scalar fallback based on runtime CPU feature detection (`core::get_cpu_features()`), maintaining zero heap allocations on all hashing hot paths.
  - **Acceleration Visibility & Reporting:** Disclosed `"AVX-512 BLAKE2sp"`, `"AVX2 BLAKE2sp"`, or `"NEON BLAKE2sp"` in `core::describe_acceleration()` and CLI startup banner.
  - **Benchmark Engine Integration:** Added `blake2sp_bulk` and `blake2sp_scalar` suites to `openrar_bench` measuring throughput and spread against a 16 MiB corpus.
  - **Conformance & Verification:** 100% bit-exact conformance to RFC 7693 KATs. Comprehensive differential testing across buffer sizes from 0B to 4 MiB and unaligned streaming splits. 49/49 CTest test suites passing (100% green).

## [1.57.0] - 2026-10-29

### Optimized

- **Compressor50 Forward-Arrival Match-Finder & Parser Throughput:**
  - **Fast Uncontested Literal Bypass:** Implemented O(1) mathematical bypass in process_available() when neither fresh match nor repeat match meets the wire admission floor (min_match_ >= 3). Bypasses 16-node horizon graph evaluation when no candidate can legally start at offset 0.
  - **Throughput Step-Change:** Boosted incompressible/high-entropy stream throughput by >7x (2.15 MB/s -> 15.47 MB/s in unit benchmarks, up to 27.7 MB/s in bench_target) and binary stream throughput by 1.7x (2.13 MB/s -> 3.58 MB/s in unit benchmarks, up to 4.3 MB/s in bench_target).
  - **Suite Execution Acceleration:** Reduced compress_tests execution time from 30.9s to 7.3s (over 4x faster overall suite throughput).
  - **Bit-Exact Bitstream Invariance:** Preserves 100% bit-exact parity with v1.56.0 compressed streams across canonical corpora (Calgary, Silesia, text, binary, random, zero-runs). Zero regression on zero-byte runs (8 MiB zeros compresses to 422 bytes).
  - **Multi-Threaded Validation:** Verified full chunk-parallel scaling (parallel_compress_tests 10/10 passing, -mt=4 scaling cleanly across methods 1..5).
  - **Full Test Matrix:** 100% clean pass across all 49 CTest test suites (0 failures).

## [1.56.0] - 2026-10-28

### Added

- **Cost-Aware Forward-Arrival Graph Parser & Symbol Arbiter:**
  - Forward-arrival dynamic programming engine over a 16-byte horizon ($H = 16$) with 17-node stack-allocated buffer, completely eliminating heap allocations in the compression hot path.
  - Terminal Horizon Padding: candidate paths naturally pad with literals and repeat codes to $H_{eff}$, ensuring fair total-cost comparison at the terminal boundary.
  - Frugal Lookahead: fresh hash-chain search is focused strictly on contested offset 1, preventing traversal explosions while capturing high-value lazy match decisions.
  - Rep0 and Slot 257 Precedence: zero-distance-overhead repeat matches and run continuations take priority on equal-length contests, maintaining optimal run compression hygiene (8 MiB zeros compresses to 422 bytes).
  - Shannon-entropy price model (`PriceModel`) computing 24.8 fixed-point bit costs for literals, length codes, distance codes, repeat match codes (Rep0..Rep3), and low-distance code bits (`ldd_cost`).
  - Bit-exact determinism: empirical prior seed tables for block 0, explicit state resetting across all Huffman tables and price models in `reset_state()`.
  - Admission floor enforcement: wire-legal floor (`min_match_ >= 3`) preventing length-2 slot-0 emissions across methods 1..5 per v1.33.1 T12 invariant.
  - Full round-trip parity with `Decompressor50` and UnRAR 7.20+.
- **Verification Suite & Assurance:**
  - Dedicated forward-arrival test suite in `compress_tests.cpp`: entropy pricing validation, slot 257 continuation enforcement, run hygiene (8 MiB zeros compressing <= 500 bytes), and bounded incompressible fallback execution.
  - Protocol I-2 reference test updates (`test_slot257_pure_addition_suppressed` and `test_selection_reference`) capturing deterministic arbiter baselines.
  - 100% green pass across all 49 CTest suites (82/82 compression unit tests).

## [1.55.0] - 2026-10-27

### Added

- **Nightly fuzzing replays retained crash reproducers** (`tests/fuzz/crashes/*.bin`)
  before any timed run, so a fixed defect cannot silently regress between fuzz
  campaigns. The 2026-10-27 StreamDecoder divergence sat committed but
  unexercised until the fuzzer rediscovered it.
- **`fuzz_zip` and `fuzz_tar` execute in CI** (assertion list + timed run); all
  eight harnesses are now covered.
- **Multi-ecosystem SDK packaging in release pipeline:**
  - Automated .NET / C# NuGet package generation (`OpenRAR.NET.<ver>.nupkg`) via `dotnet pack` with package readme integration.
  - Automated Python wheel (`openrar-<ver>-py3-none-any.whl`) and sdist (`openrar-<ver>.tar.gz`) packaging via `python -m build`.
  - Automated WebAssembly npm package tarball generation (`openrar-wasm-<ver>.tgz`) via `npm pack`.
  - All ecosystem packages are attached to GitHub releases, integrated into `SHA256SUMS`, and attested with Sigstore keyless build provenance.
- **`README.md` Status section cleaned:** Refactored historical version markers (`v1.23:` through `v1.35.0:`) into a cohesive capability matrix; eliminated the ambiguous "Not yet" row in favor of an explicit architectural non-goals definition (reaffirming permanent out-of-scope status for legacy RAR 1.5–4.0 archive creation and foreign-format archive emission).
- **`archive_tests` is back under ASan+UBSan.** The 2^24-round PBKDF2 boundary
  derivation now runs only with `OPENRAR_SLOW_CRYPTO_TESTS=1`, cutting the
  suite from minutes to 0.4 s.
- **Version gate covers all eight stamped locations** via
  `tools/bump_version.py --check` (was five, which is how the Python
  `__init__.py` stamp drifted in v1.53.0). A local pre-commit hook runs the
  gate, anchor lint, and clang-format.

### Fixed

- **StreamDecoder dropped output when a filter region crossed a block boundary
  (bug #2, closed).** A delta-filter region that starts in one block and
  completes in the next was only flushed on the `flush_cadence()` schedule. By
  the next tick the region's start had fallen out of the circular window, so
  the apply engine rejected it as stale and the decoder emitted nothing —
  observed as `ORACLE FAILURE [roundtrip]: StreamDecoder disagrees with
  one-shot decode (a=0 b=0, input=55158 bytes)` in the 2026-10-27 nightly. Both
  cadence paths now flush as soon as the head region completes
  (`ApplyEngine::has_completed_filter()`). The defensive `process_blocks()`
  call added to `StreamDecoder::feed()` in v1.45.7 was a no-op and is removed.
  Reproducer: `tests/fuzz/crashes/stream_filter_stale_window_input.bin`.
- **Oracle crash artifacts are deduplicated.** `tools/dedup_crashes.py` never
  matched `fuzz_target_failure.bin`, so oracle failures went unbucketed.
- **MSan leg no longer reports a JUnit conversion failure as success.**
- **aarch64 QEMU fallback fixed.** The fallback installed `qemu-user-binfmt`,
  which does not provide `/usr/bin/qemu-aarch64-static`; it now falls back to
  the dynamic `qemu-user` with the expected alias and verifies the path.

## [1.53.0] - 2026-10-26

### Added

- **Canonical Launchpad (PPA) Debian Packaging (`debian/`):**
  - Full compliance with Debian Policy (§8 Shared Libraries) and Ubuntu packaging standards, structuring source package format `3.0 (quilt)` for automated builds on the Canonical Launchpad build farm (Soyuz) across all architectures (`amd64`, `arm64`, `armhf`, `riscv64`, `ppc64el`, `s390x`).
  - **Multi-Binary Package Split:**
    - `openrar`: CLI archiver executable (`/usr/bin/openrar`) and manpage (`/usr/share/man/man1/openrar.1.gz`).
    - `libopenrar1`: Shared runtime library (`/usr/lib/<triplet>/libopenrar.so.1*`) implementing the frozen C ABI (`SOVERSION 1`).
    - `libopenrar-dev`: Development headers (`/usr/include/openrar/*`), pkg-config metadata (`openrar.pc`), static archive (`libopenrar_core.a`), and CMake package configurations (`openrarConfig.cmake`).
  - **Debian Metadata Suite:**
    - `debian/control`: Defining source package `openrar` and binary packages `openrar`, `libopenrar1`, `libopenrar-dev` with standard dependencies and multi-arch declarations.
    - `debian/rules`: Hardened (`hardening=+all`) makefile driving `dh $@ --buildsystem=cmake` with automated test suite validation.
    - `debian/copyright`: Machine-readable DEP-5 specification covering OpenRAR (MIT) and third-party dependencies.
    - `debian/changelog`: RFC 2822 changelog targeting Ubuntu release series (`noble`, `jammy`).
    - `debian/openrar.install`, `debian/libopenrar1.install`, `debian/libopenrar-dev.install`: Precise package component manifests.
    - `debian/watch`: UScan watchfile tracking upstream GitHub release tags.
- **UNIX Manual Page (`debian/openrar.1`, `docs/man/openrar.1`):**
  - Complete troff/groff manual page for `openrar(1)`, fully documenting commands (`a`, `x`, `e`, `t`, `l`, `lt`, `v`, `p`, `d`, `u`, `f`, `m`, `k`, `r`, `cv`, `ch`), compression options (`-m0`..`-m5`, `-md`), encryption (`-p`, `-hp`), recovery records (`-rr`, `-rv`), multi-volume slicing (`-v`), sandboxing (`-in-proc`), and standardized exit codes.
- **Pkg-Config & CPack Integration:**
  - `cmake/openrar.pc.in`: Installed into `${CMAKE_INSTALL_LIBDIR}/pkgconfig` providing standard downstream discovery via `pkg-config --cflags --libs openrar`.
  - `cmake/openrar_cpack.cmake`: Configured CPack DEB generator (`cpack -G DEB`) for direct binary `.deb` package generation.
  - `OPENRAR_BUILD_TESTS`: Configurable CMake option (default `ON`) allowing downstream package maintainers to disable test binary generation during packaging.
- **Packaging & Release Automation (`tools/packaging/`):**
  - `tools/packaging/build_deb_source.sh`: Bash script to generate clean upstream orig tarballs (`openrar_<ver>.orig.tar.gz`) and signed/unsigned source packages via `dpkg-buildpackage -S -sa`.
  - `tools/packaging/launchpad_release.py`: Cross-platform Python manager for packaging verification, version synchrony auditing, multi-series changelog generation, and automated `dput` upload orchestration.
- **Continuous Delivery (`.github/workflows/launchpad.yml`):**
  - Automated GitHub Actions workflow triggered on release tags (`v*`) or manual dispatch, generating Debian source packages, executing lintian static analysis, signing with repository secret `LAUNCHPAD_GPG_KEY`, and uploading to `ppa:geometric-dev/openrar`.
- **Documentation & User Guides:**
  - Published `docs/launchpad-packaging.md` detailing Launchpad PPA setup, Debian source packaging architecture, GPG registration, and end-user apt installation (`sudo add-apt-repository ppa:geometric-dev/openrar && sudo apt install openrar libopenrar-dev`).

## [1.52.0] - 2026-10-26

### Added

- **Competitive Multi-Engine Audit (M0):**
  - Executed full 28-row benchmark matrix comparing OpenRAR against WinRAR 7.20 x64 and UnRAR 7.20 x64 across canonical (129.4 MB), mixed (148.4 MB, 36 files), zeros (512 MB), and 1.0 GB corpora across methods m0, m1, m3, m5 in both single-threaded and multi-threaded modes.
  - Published host hardware manifest in `tools/perf/results.json` (Intel Core i7-7500U @ 2.70GHz, 4 cores, 15.9 GB RAM, Windows 11).
  - OpenRAR leads: `-m3` single-thread is **1.90x faster** than WinRAR (12.59 s vs 23.89 s; size within 2.7%); `-m5` is **1.19x faster** (47.63 s vs 56.71 s; size within 2.97%); `-m3 -mt4` is **1.39x faster** (6.17 s vs 8.55 s); `-cdc` deduplication delivers a **33% smaller archive** than WinRAR (40.68 MB vs 60.64 MB); zeros512 is **4.83x faster** (1.22 s vs 5.91 s); extraction `-mt4` delivers **1.67x MT scaling**.
- **OpenRAR v2.0 Charter & Architecture Strategy (M3):**
  - Authored and published `docs/v2.0-charter.md`, formally establishing the executive vision, cost-aware forward-arrival DAG parser, modern SIMD kernels (AVX-512, ARM NEON, GFNI RS16), streamable zero-allocation memory model, universal default-deny sandboxing, and the v2.0 frozen ABI.
- **5-Axis Ratio Attribution Synthesis (M1):**
  - Completely rewritten `PERFORMANCE.md` articulating empirical mechanisms across five orthogonal axes: (1) Window selection & FCI grid clamping (`-md=auto`), (2) Candidate source & hash chain pruning (`RAT-F`), (3) Greedy length arbiter vs cost-aware symbol pricing (`RAT-D`), (4) Multi-threaded candidate-then-stitch CDC, and (5) Content-defined chunking deduplication.
- **Section 10 Audit Intake & U-12 Dispositions (M5):**
  - **U-12 Resolved with Numbers:** Profiled extraction under BLAKE2sp data hashing with the AVX2 8-lane vertical vector kernel (`src/crypto/blake2sp.cpp:180-350`), measuring BLAKE2sp at **9.8% of extraction wall time** on canonical corpora (strictly below the 15% threshold), closing OPT-C01.
  - Formal binding dispositions assigned across all unslotted §10 audit rows (Bit-writer flush -> v2.2; Lazy re-walk -> Closed/Refuted A-7; Quick-table shape -> Closed A-1/A-2; MSB accumulator -> Closed R-M1; Inflate stored tables -> Out of Scope; GFNI half-width -> v2.3; NEON CBC -> v2.1; Thread-pool runners -> Closed v1.30/v1.50).
- **Fuzzing Triage & Sanitizer Dispositions (M2):**
  - 48h continuous fuzzing verified clean across `fuzz_decompress`, `fuzz_archive_reader`, `fuzz_filters`, and `fuzz_inflate` (0 open crashes, 0 timeouts, 0 CVE-eligible issues).
  - Confirmed MSan viability disposition (U-8): MemorySanitizer requires instrumented `libc++` runtime, maintained as containerized Linux/Clang capability; native platforms verified via ASan, UBSan, and TSan.
- **Repo-Root-Relative Path Discipline & Governance:**
  - Added Ground Rule 7 to `CONTRIBUTING.md`, Rule 3 to `architect_workflow.md`, and Standing Item 9 to Definition of Done in `docs/ROADMAP.md` §8.2, strictly prohibiting host-specific absolute paths.

## [1.51.0] - 2026-10-25

### Added

- **Sandbox Scope Expansion (Encrypted + Multi-Volume Archives).**
  - **FMM-51 Failure Mode Matrix Implementation & Hardening:**
    - **FMM-51-1 (Workbound Rejection):** Enforced PBKDF2 iteration count cap `MAX_PBKDF2_LG2 = 24` across `pbkdf2.hpp`, `header_reader.cpp`, and `archive_reader.cpp`. Returns `RAR_ERR_PASSWORD_TIMEOUT` (-16, exit 12) rather than letting hostile inputs monopolize CPU time.
    - **FMM-51-2 (Volume Descriptor Failure):** Handled missing or corrupted volume descriptors with clean failure reporting `RAR_ERR_MISSING_VOLUME` (-13, exit 6).
    - **FMM-51-3 (Worker Crash Recovery):** Worker crashes or severed IPC pipes map to `RAR_ERR_CONTAINMENT_BREACH` (-17, exit 2).
    - **FMM-51-4 (Corrupted Encrypted Header Detection):** Malformed crypt blocks map to `RAR_ERR_DECRYPT` (-18, exit 13).
    - **FMM-51-5 (Worker Memory Exhaustion):** OOM conditions in workers map to `RAR_ERR_RESOURCE_EXHAUSTION` (-19, exit 8).
    - **FMM-51-6 (Broker-Side Anti-Forgery CRC Validation):** Broker independently computes CRC-32 and BLAKE2sp over extracted stream and rejects worker-forged or corrupted payloads with `RAR_ERR_CRC_MISMATCH` (-4, exit 3).
    - **FMM-51-7 (Loud Containment Degradation Reporting):** `ExtractionReport` emits `"sandbox_active":false` in compact JSON summary when degraded mode occurs (V-2).
  - **ABI & SDK Error Allocations:**
    - Public C ABI (`include/openrar/openrar_dll.h`): allocated error codes -16 (`OPENRAR_ERR_PASSWORD_TIMEOUT`), -17 (`OPENRAR_ERR_CONTAINMENT_BREACH`), -18 (`OPENRAR_ERR_DECRYPT`), and -19 (`OPENRAR_ERR_RESOURCE_EXHAUSTION`), leaving reserved slots -8 and -10 strictly untouched.
    - Python, C#, and JS bindings updated to mirror new error definitions.
    - Updated `docs/abi-freeze.md`.

## [1.50.0] - 2026-10-25

### Added

- **Parallel CDC Fingerprint Pass (`chunk_parallel`).** Added candidate-then-stitch parallel content-defined chunking to `CdcChunker` (`src/compress/cdc_chunker.hpp`, `.cpp`):
  - **S-15 Restart Halo Correction:** Struck fixed 256 KiB restart halo fallacy; cut phase is unbounded on periodic/constant data. Implemented two-phase architecture: Phase 1 scans candidate cut points in parallel using 63-byte window overlap (matching rolling Gear hash warmup); Phase 2 serial stitcher deterministically replays cuts.
  - **Candidate Interval Encoding:** Coalesces consecutive candidate matches into `(start_off, count, flags)`, preventing candidate vector memory explosion on repetitive data ($O(1)$ representation) and capping entries at `range_len / 1024` with fallback diagnostics (G-9).
  - **Cut-Set Identity Gate (`cdc_parallel_cutset_equals_sequential`):** Verified byte-for-byte, offset-for-offset, and hash-for-hash identity between sequential `chunk()` and parallel `chunk_parallel()` across 5 named corpora, 4 thread configurations (2, 3, 4, 8), and all 16 residues mod 16 KiB.
  - **Negative Test Proof:** Implemented test-only 256 KiB restart halo chunker in `cdc_chunker_tests.cpp` and asserted that it fails on constant runs, confirming the S-15 flaw.
  - **CLI Fingerprint Integration:** Wired `chunk_parallel` into `main.cpp` for files >= 512 KiB and <= 256 MiB when MT is active.

### Optimized

- **Encoder `prev_` Uninitialised Allocation (OPT-P01).** Factored shared `default_init_allocator` into `src/core/default_init_allocator.hpp` and updated `prev_` / `prev64_` in `Compressor50` to use uninitialised allocation (`resize(win_size_)` instead of `assign(win_size_, -1)`). Eliminates hundreds of megabytes of redundant zero/fill writes per MT session start while provably maintaining safety through `head_` validation and distance bounds.
- **FastCDC Normalisation Correction (OPT-K02).** Corrected no-op FastCDC mask normalization in `CdcChunker` from identical 16-bit popcounts to distinct-popcount masks: strict (17-bit: `0xFFFF800000000000ULL`, $2^{-17}$) between MIN (16 KiB) and AVG (64 KiB), and light (15-bit: `0xFFFE000000000000ULL`, $2^{-15}$) between AVG and MAX (256 KiB), maintaining average target chunk size of 64 KiB.

## [1.49.0] - 2026-10-25

### Added

- **WASM Streaming Archive Encode (`createArchiveStream`).** Added streaming archive creation to `openrar-archive.js` and TypeScript typings in `openrar-archive.d.ts`.
  - Yields chunks incrementally through `ReadableStream<Uint8Array>` and async iterables (`[Symbol.asyncIterator]()`).
  - **Parity Rule (I-3):** Streamed chunks concatenated are 100% byte-identical to one-shot `createArchive` for identical inputs.
  - **Fail-Closed Semantics:** Errors and aborts terminate the stream immediately via `controller.error(err)`, never cleanly closing a partial archive.
  - **OOM Handling:** Out-of-memory transitions cleanly map to `RAR_ERR_NOMEM` (-5) and unroll state without leaking `WebAssembly.RuntimeError` to host JavaScript.
  - **Chunk Ownership:** Engine memory is never retained or freed by the host; transfer semantics apply strictly to caller-owned decoupled copies.
- **Node-Only Mock Harness for WASM Tests (`mock_module.js`).** Defeated Vacuous-Pass Vector 1 (V-1) per Invariant G-9. Implements an Emscripten C-ABI memory arena and block codec simulation enabling 49/49 WASM JS test suites to execute and assert correctness in native Node environments where `dist/` is unbuilt.
- **WASM Memory Accounting.** Documented formal 3-class memory accounting table in `docs/wasm-limitations.md` §4.3.1 (Static, Dynamic — caller, Dynamic — engine). Added permanent audit-clean disposition for bespoke `Archive` class in §4.3 (`deferred: post-v1.52`, owner: `geometric-dev`).

### Fixed

- **M5 32-bit Bit-Position Width (OPT-D02).** Widened `BitReader::consumed_`, `size_`, `fetched_`, `bit_pos()`, `byte_pos()`, `bits_remaining()` and callback constructor `size` in `src/compress/decompressor50.hpp` and `src/compress/decompressor50.cpp` to `core::uint64`. Fixed narrowing of block boundary calculations to `size_t` so packed inputs >= 512 MiB do not wrap bit positions to 0 on wasm32 and ILP32 platforms. Added zero-allocation boundary unit test asserting exact bit width across $2^{29}-1, 2^{29}, 2^{29}+1$ bytes in `tests/unit/bitreader_stream_tests.cpp`.

## [1.48.0] - 2026-10-25

### Added

- **Cross-Format Transcode (`cv` Phase 2).** Complete Phase 2 milestones for the `cv` command:
  - **Symlink Legality Matrix (M0):** Unified 18-rule symlink validation matrix in `ArchiveMutator::validate_symlink_target` / `ForeignTranscoder`. Relative and absolute symlinks, directory and file symlinks, traversal limits (`..`), containment checks, and self-references are strictly validated. Illegal symlinks are safely skipped during transcode with warnings without failing the entire conversion, while legal symlinks are preserved verbatim (including `foreign_tar` raw link targets).
  - **Solid Mode & High-Resolution Timestamps (M1):** Added `-s` solid archive encoding support and high-resolution mtime, ctime, and atime extra field preservation across ZIP (Extended Timestamp `0x5455`, NTFS extra `0x000a`) and TAR (POSIX ustar, PAX `mtime`/`atime`/`ctime`) to RAR5 `0x03` file time records.
  - **FILECOPY Duplicate Deduplication (M2):** Implemented identical entry deduplication using RAR5 `REDIR_FILECOPY` (redir type 5). Identical uncompressed files share compressed data streams, saving archive space. In-memory extraction (`ArchiveReader::extract_entry_to_memory`) transparently resolves FILECOPY records against master entries.
  - **ZipCrypto Security Posture Note (M3):** Documented ZipCrypto deprecation posture in `docs/SECURITY_ARCHITECTURE.md` and `docs/EXTRACTION_CONTRACT.md` detailing security risks and refusal rationale.

### Fixed

- **Linux openat2 macro conflict in containment (`containment.cpp`).** Fixed a compile failure under Linux Clang where `constexpr uint64_t RESOLVE_BENEATH` conflicted with the `<linux/openat2.h>` preprocessor macro. Guarded definitions with `#ifndef` / `#define` and updated bitmask values to match the Linux kernel constants (`RESOLVE_BENEATH = 0x08ULL`, `RESOLVE_NO_SYMLINKS = 0x04ULL`).
- **Fuzzer differential oracle false positive on bit-flipped streams (`fuzz_target.cpp`).** Corrected `exact` assertion parameter in the `bitflip-diff` fuzzing lane. Corrupted streams with inverted bits can legitimately diverge at block bit boundaries between streaming sequential decoding and block-bounded parallel worker decoding. Added explicit `roundtrip-diff` with `exact=true` on clean compressed streams.

## [1.47.0] - 2026-10-24

### Security & Confinement

- **macOS Seatbelt sandboxed worker isolation (M0/M0b).** Implemented Apple Seatbelt isolation profile (`sandbox_init` / SBPL) in `spawn.cpp` allowing dyld system libraries, frameworks, and `/dev/urandom` while denying file writes, network, fork, and exec. Worker executable path dynamically resolved via `_NSGetExecutablePath`. Handled `--install-seatbelt` CLI flag propagation in `worker_main.cpp` and `worker_broker.cpp` with fail-closed exit code 4 on error.
- **Foreign-format fuzz targets (M1/M2).** Added standalone and libFuzzer fuzzing targets `fuzz_zip` and `fuzz_tar` in `tests/fuzz/` covering central directory versus local file header oracle checks, ZIP64 extensions, hostile PAX records, GNU LongLink records, and extraction memory ceilings. Wired into CMake under `OPENRAR_FUZZ`.

### Fixed

- **WAV PCM audio filter detection integer bounds (OPT-F01 / M5).** Eliminated potential signed 32-bit arithmetic overflow and truncation in `Filters50::detect_filter` (`filters50.cpp`). Stride calculation now uses unsigned 32-bit arithmetic, verifies exact byte alignment `(total_bits % 8 == 0)`, and validates `1 <= stride <= 32` before narrowing to `uint8`. Malformed combinations (`ch=2, bps=1032`, `ch=0xFFFF, bps=0xFFFF`) reject delta filter application without crashing.
- **Parallel decode TSan validation (M3).** Validated thread handoffs, turn-ordered publishing, and bounded queues in `parallel_decode.cpp` under ThreadSanitizer. Added explicit multi-span assertion `REQUIRE(diag.spans >= requested);` in `two_phase_tests.cpp`.

## [1.46.0] - 2026-10-24

### Added

- **Automatic dictionary sizing (`-md=auto`).** Dictionary size can now be auto-selected per entry based on compression method and input size. Sizing is a deterministic mathematical mapping $f(\text{method}, \text{input\_size})$ satisfying Invariant G-3 (cross-host byte-identity, no host RAM sniffing). Supports `-md=auto`, `-md:auto`, `-mdauto`, and default auto-selection. Ceilings: m0 (128 KiB), m1 (512 KiB), m2 (2 MiB), m3 (64 MiB), m4 (64 MiB), m5 (256 MiB). Explicitly refused by `cv` command (`EXIT_USAGE = 7`).
- **Public C ABI Sentinel.** Added `#define OPENRAR_DICT_AUTO 0` to `include/openrar/openrar_dll.h`.
- **Consumer-side window optimization (OPT-D01).** Sliding window memory is now allocated uninitialised via standard C++17 `default_init_allocator<core::byte>` in `Decompressor50`, eliminating redundant page zeroing on resize.
- **Decoder allocation clamping.** For non-solid members with known unpacked size, `ArchiveReader` clamps the decompressor allocation window to `min(declared, round_up_pow2(max(unp_size, 128 KiB)))` while preserving the declared window for 446/430 symbol table flavor selection.
- **Adversarial dictionary ceiling guard.** `Decompressor50` enforces `declared_win > ALLOC_LIMIT` (64 GiB) upon entry, preventing hostile dictionary declarations from evading safety limits via clamped allocation windows.

## [1.45.7] - 2026-10-23

### Fixed

- **Parallel decode repeated its own output on a mid-span failure.** `decode_entry` decided whether a failed span applier had emitted anything from `total`, which `apply_span_records` only writes back when a span *completes*. A span that emitted and then failed left the counter at its pre-span value, so the partial output already in the consumer was classified as pre-emission and `run_sequential()` appended a second full copy of the member - a 37-byte input emitted 1081382 bytes into a 1052692-byte destination (`fuzz_target` `ORACLE FAILURE [bitflip-diff]: decoder emitted past dest_size`, a=1081382 b=1052692). The fallback now keys off bytes actually handed to the callback (`emitted == 0`) and never retries after emission; the reproducer is retained at `tests/fuzz/crashes/parallel_fallback_dup_input.bin`.
- **Nightly fuzz runs finish and keep their crashes.** Every scheduled run had been killed at the workflow's 120-minute ceiling because the per-fuzzer budget (1800s default) outran it; the scheduled default is now 600s (dispatch still allows up to 900s) and the job uploads crash artifacts (`crash-*`, `fuzz_target_failure.bin`) with `if: always()` so a failure is inspectable after the runner is gone.
- **README switch table.** The `-oz` row carried literal CR/LF from its payload example, splitting the table and breaking every row after it; the payload is shown inline as `[ZoneTransfer]\r\nZoneId=N\r\n`.
- **Sanitizer legs.** First local run of the clang ASan+UBSan lane (WSL Ubuntu 24.04, clang 18.1.3) found no findings in the library, but five suites could not run under it. `fuzz_file_handle` was registered without `-runs` and, being a libFuzzer binary under clang, ran until killed (`-runs=500` now); the SFX launcher's `RLIMIT_AS` cap is skipped in ASan/TSan/MSan builds only (their shadow map needs terabytes); the sandboxed-worker suite skips under any sanitizer (runtimes need syscalls seccomp denies; a UBSan vptr report there was a false positive from the blocked probe); `python_conformance` preloads the sanitizer runtimes. New `src/core/sanitizer.hpp` detects clang builds (`__SANITIZE_ADDRESS__` is GCC-only, so the old skip never fired under clang).
- Verified: ASan+UBSan, UBSan-only and plain Release on Linux/clang; the plain leg runs 54/54 including the sandboxed worker (seccomp denial matrix). The sandboxed worker is not exercised under a sanitizer.
- **Release attestation covers every asset.** `release-assets` attested `openrar-*/openrar-*.zip`, a path that has matched nothing since the job switched to root-level zips (v1.30), so releases only ever attested `SHA256SUMS` while SECURITY.md promises each artifact — `gh attestation verify` on a v1.45.0 zip returned 404. The subject list is now the full release set: `openrar-*.zip`, `SHA256SUMS`, `openrar-*-sbom.json`. The zips of v1.30 through v1.45.0 remain unattested; releases cut after this fix are covered.
- **ci-watch can actually report green.** The watcher counted `MSan (best-effort)`'s `continue-on-error` failure as fatal, so it exited 1 on every run — including runs the platform itself concluded success — contradicting docs/versioning.md ("Exit 0 is the only green") and making it useless as the push; watch; tag gate. Exit 0 now means the run itself concluded success (non-gating failures are listed as NON-GATING), exit 1 means it did not, and fail-closed behavior (unreadable job list = exit 2) is unchanged. Also fixed: under Windows PowerShell 5.1 `ConvertFrom-Json` returns a top-level JSON array as one nested object, which made both the sha and ref filters pass for *any* run, so `-Sha`/`-Ref` silently watched the newest run instead of the requested one (pwsh 7 enumerates and never showed it). The parse now assigns before `@()`, so both shells resolve identically — verified against green-with-MSan-red, failed, and tag runs on both shells.

## [1.45.0] - 2026-10-22

Rollup release. It carries the uncommitted v1.43 census work and the v1.44 A-6
back-shift, the v1.44 verification substrate, v1.45 milestones M0-M2 (build
modularization), and the remediation of the Phase 2 code audit
(`docs/review-master-plan.md`). The rest of the v1.45 roadmap item (M3 onward)
continues as v1.45.x patches.
### Changed

- **Encoder output changes (A-6 back-shift).** `find_match_impl` now trades a
  floor-legal alternative candidate for the shipped one when it saves at least
  8 static bits on both branches. Measured on real corpora, `-mt1`: -0.11% to
  -0.55% packed size (corpus.txt m3 1,808,074 -> 1,802,501), pack time +0.4-0.6%.
  Streams are valid RAR5 and decode identically, but archives are not byte-identical
  to v1.42.x output. `OPENRAR_NO_BACKSHIFT=1` reproduces the previous bytes exactly.
- **Dictionary table flavor now follows the header, not the window.** The
  446-entry ExtraDist tables are selected by `unp_ver 1` *without*
  `FCI_RAR5_COMPAT` (what the reference binary does); a RAR5-algorithm member may declare any
  window up to 64 GiB with 430-entry tables. The encoder always writes 430-entry
  tables (match distance capped at 4 GiB) and the decoder takes the flavor per
  member from the header, including partway through a solid chain.
  **Compatibility note:** archives written by an earlier openrar with a dictionary
  above 4 GiB *and* more than 4 GiB of input carry 446-entry tables behind a
  RAR5-compat header. RAR has never been able to read those and openrar now rejects
  them as well. Smaller inputs were always written with 430-entry tables and are
  unaffected.
- **Decoder window is allocated as output arrives.** A large declared
  dictionary no longer commits memory up front: on 64-bit the window reserves
  address space and commits pages as the output grows (a growable vector
  below 64 MiB and on 32-bit/WASM). A 64 GiB-declared archive tests with a
  9 MiB peak, and a few-hundred-byte hostile header can no longer make the
  decoder commit 64 GiB. Members no longer zero the whole window at start.
- **Encoder memory is bounded by the input.** The streaming, parallel and
  solid encoders size match-finder state from the input rather than the
  declared dictionary (`-md8g` over a 24 MiB file used to fail with
  out-of-memory). Headers still record the declared size.
- Build: `CMakeLists.txt` is a 72-line orchestrator over `cmake/*.cmake`
  modules; the DLL no longer double-compiles the two stream TUs; sanitizer
  builds use `-DOPENRAR_SANITIZE=<list>` (`cmake/sanitizers.cmake`); `-DOPENRAR_SANITIZERS=ON`
  remains an alias for `address,undefined`.
### Added

- **Verification substrate (v1.44).** A standalone test runner
  (`tests/support/test_runner.*`) with `--test-case`, JUnit output and per-case
  timing over all unit suites, built on vendored doctest 2.4.12; `docs/FMM.md`
  failure-mode map; `tools/anchor_lint.py` (CI `roadmap-lint`) and the
  assert ledger `docs/v1.44-verification-ledger.md`; the fail-closed
  `tools/ctest_to_junit.py` aggregator wired into every CI lane.
- `tests/fuzz/fuzz_target.cpp`: libFuzzer target with four lanes (hostile decode
  over both table flavors, compress/decompress round trip with truncation and
  bit-flip oracles, sequential-vs-two-phase differential, BitReader model
  check). Registered in ctest and the nightly fuzz job.
- `tests/bench/bench_target.cpp`: compress/decompress/Delta throughput at
  64 B-1 MiB with a per-iteration allocation counter (Google Benchmark when
  installed, built-in runner otherwise).
- Interop gate: Track 19 (dictionaries 64m-64g, both directions against
  UnRAR/RAR, plus a peak-memory check), Track 20 (opt-in `OPENRAR_GATE_HEAVY=1`:
  a real RAR7-algorithm member over 4.5 GiB), and `--only <track>`.
### Fixed

- **Recovery:** repair of multi-physical-shard records no longer trusts an
  unvalidated shard count (heap overflow on 32-bit, multi-GiB allocation on
  64-bit); `.rev` repair renames corrupt volumes aside only after the decoder
  initialises and restores them on any later failure; duplicate `.rev` slots are
  no longer counted as extra parity.
- **Decoder:** match distances are decoded and range-checked in 64 bits before
  use (shift-by-32+ UB and window-check bypass on 32-bit/WASM); symbols or
  lengths built from zero padding past the end of a truncated stream now fail the
  stream (`BitReader::truncated()`); 58-64-bit peeks no longer zero-fill with
  input remaining; a token overrunning its block's bit size is rejected
  consistently by the sequential and two-phase decoders; the unflushed-output
  limit now leaves headroom for one maximal match, so valid streams at the
  64 KiB window floor no longer fail (found by the new fuzz target).
- **Encoder:** a member with an explicit dictionary under 128 KiB and `unp_ver==1` now always carries `FCI_RAR5_COMPAT` (it was written only for windows of at least 128 KiB, so the encoder's 430-entry tables met a 446-entry decoder); distance-0 self-matches from a 4 GiB hash-chain alias are
  rejected; match finding loads are little-endian on every host; the lazy-match
  clamp respects the filter region at `cur_ + 1`.
- **Foreign formats:** ZIP64 extra fields are parsed per field (a >4 GiB file
  that compressed below 4 GiB no longer misreads the local offset as the packed
  size), and extent checks cannot wrap; TAR members whose size comes from a pax
  `size` record are framed correctly; pax uid/gid are overflow-checked; ZIP and
  transcode timestamp conversion no longer overflows signed 64-bit. The ZIP NTFS extra (0x000A) read the tag/size pair from the reserved word, so NTFS timestamps were never honored (DOS time was always used); they now are, clamped to 1970-3000.
- **Archive parsing:** truncated `FHEXTRA_CRYPT` records fail the header
  instead of yielding zeroed key material; per-file encryption checks the crypt
  version and gates `PswCheck` on its SHA-256 checksum; an extra area larger than
  the room after the fixed fields is rejected; `open_ex(strict_volumes)` fails
  on an entry whose data runs past the end of its volume.
- **Streams:** `StreamDecoder` output retained without a flush sink is capped
  (decompression-bomb vector on WASM/DLL); `MappedFile`/`BufferStream` seeks no
  longer overflow signed 64-bit and a negative absolute offset fails.
- Unit-test runner: four suites passed a hard-coded case count lower than their
  case table, so newly added cases were silently skipped; every suite now derives
  the count from its table.
### Performance

- Delta filter: in-place with no per-call buffer, SSE2/NEON kernels for 2 and
  4 channels, single sequential pass for other channel counts.
- `BitOutput` writes through a raw cursor with geometric growth; `price_fresh`
  uses a bit scan; BLAKE2sp runs 8-way on AVX2 (runtime-selected, byte-identical
  to the scalar path); Inflate uses one linear window/output buffer, bulk stored
  blocks and doubling overlap copies; the header reader, prescan, and recovery
  repair loops drop per-call allocations.
### Verification and known gaps

- Windows x64 Release: 46/46 ctest suites, 27/27 interop gate stages, and the
  fuzz standalone sweeps pass.
- Regression tests added for C-01 (hostile RR reassembly geometry), C-03
  (sub-128 KiB dictionary round trip), C-04 (zero-distance candidate) and C-08
  (ZIP NTFS FILETIME, reachable on x64).
- Known gaps, no CI leg exists: C-02 (32-bit/WASM distance shift) and C-07
  (big-endian loads and the NEON mask) are fixed by review only, with no 32-bit
  or big-endian test run. Also not run for this release: the clang
  libFuzzer/ASan/UBSan lane (it runs in the nightly job) and the NEON Delta
  kernels (reviewed, no ARM host). The Track 19 cases that RAR/UnRAR could not
  verify for lack of RAM (the 64g cases and some 8g) are checked by openrar only;
  the gate lists them. Track 20's encode leg needs ~48 GiB and was not run.

## [1.42.1] - 2026-10-15

Completes the v1.42.0 WASM worker fix: the per-call `Worker` probe made the real
off-thread path reachable, which exposed two latent defects the main-thread
fallback had always hidden.

### Fixed

- **The WASM worker protocol could not actually round-trip** (`wasm/js/worker.test.mjs`):
  the Layer-2 fake `Worker` delivered each host request back to the host's own
  `onmessage` and never forwarded it to `worker.js`, and it provided no
  worker-to-host channel at all — so the protocol only appeared to work while
  `createOpenRARWorker` returned the main-thread fallback. The shim now bridges
  both directions (host→worker via `worker.js`'s `self.onmessage`, worker→host
  via `self.postMessage`), so the real protocol is exercised end to end.
- **A non-cloneable argument threw synchronously instead of rejecting**
  (`wasm/js/worker-host.mjs`): `#call` validated `args` with a bare
  `assertPostable`, so `worker.compress(<function-bearing object>, ...)` threw
  out of the async API rather than returning a rejected promise. It now rejects,
  matching the rest of the handle surface.

## [1.42.0] - 2026-10-15

Performance and correctness release implementing the two-phase optimization
backlog of `docs/v1.41.1-code-review.md` (`OPT-01`..`OPT-29`) across the
compressor, decompressor, filters, DEFLATE, CDC, Reed-Solomon, CRC-64 and CLI
subsystems, plus two latent encoder defects the new fast paths exposed and one
WASM worker-protocol fix. Validated by the full 47-suite CTest matrix and a
four-engine benchmark (`old`/`new` OpenRAR, WinRAR, UnRAR) over the canonical
129 MB, mixed, 512 MB zeros and 1 GB corpora — every archive
cross-extraction-verified, no speed regression (new ≤ old on every row; up to
−27% on canonical `-m3 -mt4`, −25% on the 1 GB `-m3 -mt4` row, −38% on 512 MB
zeros `-m1`).

### Performance

- **Compressor (`OPT-01`..`OPT-09`):** `BitOutput` writes straight into the
  block buffer (no intermediate 256 KiB staging copy); branchless unsigned
  modular distance reconstruction; a dedicated `crc_pos_` unpacked-CRC cursor;
  Kraft-exact downward Huffman length-limiting; stack-resident Huffman tables;
  lazy internal-window allocation with per-worker reuse; large-window-specialized
  match finding with cross-platform prefetch and 4-byte prefix skip; synchronous
  4-wide batched match-body hashing; dead-branch removal in token emission.
- **Decompressor (`OPT-16`..`OPT-19`):** 8-byte `bswap64` accumulator refill and
  single-check `get_bits`; removal of the duplicate `unp_ptr_` window cursor;
  distance-1 RLE `memset` fast path; bounded persistent filter scratch buffers
  (≤ 1 MiB, honoring `docs/invariants.md` §2).
- **Filters / DEFLATE / CDC (`OPT-20`..`OPT-25`):** vectorized Delta
  encode/apply (SSE2 + NEON); MSVC-ARM64 bit-scan and `memchr`-based E8
  detection; pre-reversed `Inflate` root LUT and chunked window copies; removal
  of the dead 256 KiB `CdcStreamChunker` buffer with a 64-bit offset; read-cursor
  compaction replacing the `O(N²)` `StreamDecoder::in_queue_` shift.
- **Reed-Solomon / CRC-64 (`OPT-26`, `OPT-27`):** process-wide shared GF(65536)
  tables plus x86 SSSE3/AVX2 nibble-LUT fold kernels; slicing-by-8 CRC-64.
- **CLI / multi-file batching (`OPT-14`, `OPT-15`, `OPT-28`, `OPT-29`):** the
  stale 16 MiB chunk floor is gone; the block pipeline seeds each chunk in
  memory and recycles worker buffers; multi-file batches no longer starve cores
  when `queue.size() < -mtN`; single large unencrypted files stream directly to
  the archive under `-mt>1`.

### Fixed

- **`BitOutput::put_bits64` emitted the wrong high bits for 33..63-bit fields**
  (`src/compress/compressor50.hpp`): the high half was extracted with
  `value >> (num_bits - 32)` instead of `value >> 32`, which only coincides at
  `num_bits == 64`. Latent until the combined distance-code emission packed a
  code+extra into one 33..49-bit call; it corrupted every large-distance token
  at `-m5`. Pinned by `test_bit_output_put_bits64`.
- **Parallel store-fallback wrote a bogus `data_crc32`**
  (`ArchiveMutator::prepare_add_file`): for an incompressible file under
  `-mt>1`, the store fallback overwrote the pipeline's valid `stream_crc` with
  the never-fed `crc_calc.get()` (`0`), so every decoder reported a checksum
  error on byte-correct stored data. Guarded by `used_parallel`; pinned by
  `test_store_fallback_parallel_crc`.
- **WASM worker protocol was unreachable off-thread** (`wasm/js/worker-host.mjs`):
  `Worker` availability was probed once at module load, so hosts that install a
  `Worker` after importing (a polyfill, or the test fake) always got the
  main-thread fallback and the real off-thread path was untestable. The probe is
  now per-call; `worker.test.mjs` also now passes the intended non-cloneable
  object so its "reject loudly" assertion actually fires.

## [1.41.1] - 2026-10-14

Security and correctness release driven by an independent review of an external
audit. The audit's ~30 proposals were re-derived against the source and
triaged: most were kept in modified form, several were rejected as wrong or
already-fixed, and the two most serious findings were ones the audit did **not**
contain. Theme: **depth arithmetic that did not match the path it was
describing**.

### Security

- **Relative symlink target escaped the extraction root (P0)** -
  `calc_allowed_depth()` counted the components of the RAW header name, but the
  destination is built from `io::sanitize_archive_path(name)`
  (`open_contained_writer`, `archive_reader.cpp`). Two name shapes inflated that
  count by exactly one, granting every relative target one extra `..` of reach:
  a trailing separator (`a/b/`, which the old code also special-cased as a
  "directory" and credited a full extra level) and a drive prefix (`C:/a/b`,
  where `C:` is stripped by sanitization but counted as a component). A crafted
  entry `a/b/` with `redir_type=1` and target `../../evil` produced a live
  symlink resolving outside the root. Both functions now derive their depth
  from the sanitized name. Regression tests added.
- **Hardlink / FILECOPY source escaped the extraction root (P0)** -
  `get_dest_root()` had the same raw-name miscount, so it stripped one level
  too many and landed the confinement root *above* the extraction root. A
  `redir_type=5` entry named `C:/a/b` targeting `../secret.txt` copied a real
  file from outside the root into the tree. Same fix; covered by a new test that
  pins `FilecopyOutcome::TargetUnsafe` for every escaping shape and still
  materializes an in-root source.
- **Destination-policy symlink check suppressed across archives** - `close()`
  cleared `links_created_` but not `symlink_chain_checked_`, the reader-lifetime
  cache that short-circuits `has_symlink_parent_cached()`. Reusing one
  `ArchiveReader` across two archives carried the first archive's verified chain
  into the second. Not a containment bypass (the anchored write-time walk still
  re-verifies every entry), but a destination-policy suppression.

### Fixed

- **`-mc` / `-m` were silently dropped for files over 16 MiB in multivolume
  archives** (`add_file_to_archive_vol`): the >`SPOOL_MEMORY_THRESHOLD` branch
  built its `StreamEncoder` without `filter_cfg`, while every other encoder call
  site - the non-volume prepare, the direct-stream batch writer, and this same
  function's in-memory branch - honours it. The same file packed differently
  depending on its size and whether the archive was multivolume.
  `volume_tests.cpp::test_volume_spool_honours_filter_cfg` pins it.
- **QuickOpen buffers built and discarded under encrypted headers** - four
  `want_qo` sites lacked the `!header_encrypt_mode` guard the other four
  carried, so every header was staged into `qo_arena` (and, for retained
  entries, re-read from disk) for a payload that is never emitted.
- **`PendingTempReclaim` / stranded lock temps**: a Phase 1 failure in
  `lock_archive` on volume N abandoned the `.lck_tmp` files already produced for
  volumes 0..N-1. Those names are unique per attempt, so nothing ever reclaimed
  them.
- **FILECOPY with an unstattable source emitted `unpacked_size=0`** - the documented
  header shape that corrupts chain-member decodes under the reference decoder.
  Now fails closed.
- **Windows FILETIME conversion overflowed** on both the low side (signed
  overflow, UB) and the high side (silent wrap) for out-of-range stamps; the
  deferred-directory field was also `uint64` while legitimately holding negative
  pre-1970 values, costing two implementation-defined conversions per
  application. Both ends are now clamped and the field is `int64`.
- **Stored extraction ignored its own extent seam and its seek result**: the
  extent loop in `extract_store_entry_impl` opened volumes by name (bypassing
  the attached-handle path the sandbox worker relies on) and left both seeks
  unchecked, so a failed seek wrote verbatim-garbage that the CRC/BLAKE2sp gate
  would then report as a successful extraction of the wrong bytes.

### Performance

- `read_packed_data` allocated and page-touched a fresh 1 MiB staging vector per
  megabyte and then `memcpy`'d it into the destination; it now sizes once and
  reads straight in.
- `copy_stream_region` allocated a 1 MiB transfer buffer per call, in loops over
  retained entries; callers in a batch now share one.
- Bulk delete and batch-add name matching were O(offsets x entries) /
  O(batch x entries) rescans; both are hash lookups now. (The audit's proposed
  `.mv_bak` remap was rejected: keying on `path::string()` is case-sensitive
  while `path::operator==` is case-insensitive on Windows, and a miss would
  leave extents pointing at volumes the writer then recreates - silent
  corruption.)
- QuickOpen: per-entry header reads go straight into the arena (no temporary),
  and the per-entry VINT buffers are reused with the CRC streamed off the arena.
- Archive open: header-body, QuickOpen-entry and per-volume buffers are hoisted
  out of their loops; the SFX signature scan uses `memchr` for the leading byte
  instead of an 8-byte compare at every offset.
- 32-bit/WASM guard on the dictionary window, so a large `-md` can no longer
  wrap at the `size_t` narrowing and leave the encoder and the recorded
  `win_size` disagreeing.
- `Compressor50` computed a BLAKE2sp digest over 100% of the uncompressed input
  on the compression thread and never read it: `hash_blake2_` had no getter, no
  `finish()` and no consumer anywhere in the repo, and the archive writer gets
  its checksum independently. Removed. (Second-audit pass; the audit's
  "15-25% of CPU" figure is not supportable - the real saving is well under 2%.)
- `write_block` constructed a fresh `BitOutput` per block, reserving a 256 KiB
  transfer buffer each time; on incompressible input the block boundary fires
  every ~32 KiB, so that was a 256 KiB allocation cycle per 32 KiB of input. The
  buffer is now a reused member.
- `ApplyEngine::flush_pending` copied each filter region out of the ring window
  one byte at a time and then copied it a second time into a separate output
  vector before running an in-place transform. It is now one or two `memcpy`s
  across the wrap, transforming in place (only Delta genuinely needs a second
  buffer).
- Reed-Solomon scalar fold: the 256-entry GF lookup tables cost a fixed ~1 us to
  build regardless of block size, which dominates for the small groups that
  small archives and 512-byte sectors produce. Below 2 KiB the fold now uses
  direct log/exp multiplies instead - the same trade the GFNI/NEON remainder
  loops already make, and bit-identical by construction.

### Fixed

- **Span match distances above 4 GiB truncated to a u32** (`decode_span`): the
  distance is 1-based and a maximal 4 GiB v0 window has the single value 2^32,
  which does not fit `OpRecord::a`. It is now stored 0-based (`[1, 2^32]` ->
  `[0, 0xFFFFFFFF]`), which is exact for the whole range and does not depend on
  the caller having gated the window size. (The audit's proposed
  `distance > 0xFFFFFFFF -> reject` would have *diverged* from the sequential
  decoder, which accepts that value - i.e. a regression.)
- **Over-complete Huffman descriptions were decoded as garbage**
  (`HuffmanDecoder::build`): a crafted block header could supply code lengths
  whose Kraft sum exceeds 1, leaving `decode_len_` non-monotone and the decoder
  emitting arbitrary-but-in-bounds symbols instead of failing. `build` now
  enforces the partial Kraft inequality, which rejects exactly the impossible
  tables and leaves every legal complete, sparse or empty table untouched.
- `BitReader::peek_bits`/`peek_bits64` could evaluate a shift by the type's own
  width - undefined behaviour - when a starved streaming callback left the
  accumulator empty at a maximum-width request. Return early when the whole
  request is already buffered.
- `Compressor50::compress_buffer_parallel` underflowed its per-chunk seed length
  when `win_size == 0` (a public parameter with no lower bound), producing a
  wild seed pointer. It now substitutes the declared default.

### Fixed (caught by the first v1.41.1 CI run)

The v1.41.0 naming/style pass renamed ~100 `k`-prefixed constants but was never
itself run through CI. Two of those renames collided with existing local names:

- **GFNI affinity matrices were built for the wrong operand**
  (`gfni_encode_byte_map`): the multiply-coefficient parameter `K` was renamed
  to `k`, colliding with the eight-iteration loop variable of the same name. The
  parameter was shadowed and ignored, so every matrix was built for the bit
  index instead of the coefficient — a silent miscompilation that the runtime
  calibration masked by simply rejecting the kernel. Loop variable renamed; the
  coefficient is used again.
- **Recovery parity/repair folded with an uninitialised chunk size**
  (`recovery_writer.cpp`): the block constant `CHUNK` was renamed to `chunk`,
  colliding with the per-iteration `size_t chunk` and making its initialiser
  read itself. Only the aarch64 `-Wmaybe-uninitialized` leg reported it; on x64
  it silently used a garbage size. Constants renamed `chunk_size`.
- **WASM contract gate looked in the old output directory**
  (`wasm/js/check-exports.mjs`): it resolved `../dist` (`wasm/dist`) while the
  npm-packaging move had relocated the build output to `wasm/js/dist`. Every
  sibling wrapper and test already resolved `./dist`; the gate now matches.
- Dead symbols the stricter warnings rejected removed: `UNICODE_VERSION_CP`
  (generated file + generator), `CHUNK_PAYLOAD`, `CheckOwnedDir::owned_by_cache_`.
- `unix_to_filetime100` is now compiled only on Windows, where it is used.
- **WASM worker protocol was unreachable off-thread (and so untestable)**
  (`wasm/js/worker-host.mjs`): `Worker` availability was probed once at module
  load, so any environment that installs `Worker` after importing the module - a
  polyfill, or the new `worker.test.mjs` fake - got the main-thread fallback and
  never exercised the real protocol path. The probe is now per-call.
  `worker.test.mjs` also passed a plain Uint8Array where it clearly meant to
  pass its non-cloneable `bad` object, so its "reject loudly" assertion could
  never fire; corrected.

### Notes

- Rejected from the external audit after verification against the source: the
  `enc_residual` "O(N) memmove" (the erase moves at most 15 bytes, and the
  proposed replacement copies the same bytes it claimed to save); `KeyScrubGuard`
  (`crypto::secure_wipe`, `~Rar5Keys` and `~Aes256` already scrub in the right
  destruction order); `parse_part_number` (`atol` saturates and the value is only
  compared `> 1`); the QuickOpen `struct_end` 32-bit wrap (the 2 MiB cap is the
  left operand of the same `||`); and `extract_store_entry_impl` as a callee of
  `extract_entry_impl` (it would have dropped the session-registry insert and
  silently skipped every stored hardlink).
- Rejected from the follow-up encoder/decoder audit, each checked against the
  source: the `BitOutput::align_byte` "stale acc_ bits" claim (the extraction
  window is strictly inside the valid bits, and `align_byte` with an empty
  accumulator is unreachable); the `dist_code << extra_high_len` shift-by-32 UB
  (guarded to <= 31 by `dist_len >= 1`); the `consume_bits` `1 << 64` shift (the
  mask is evaluated only after `n_` has been decremented, so it is <= 63); the
  4-wide batcher `+7`-vs-`+8` out-of-bounds read (a second conjunct,
  `unhashed_pos_ + 7 <= cur_`, plus the `cur_ + 4 <= src_loaded_` guard, already
  bounds it with 3 bytes to spare); the ARM/E8 SIMD over-read (every load is
  in-bounds exactly, by the loop conditions); `% win_size_` -> `& win_mask_`
  (the window is a non-power-of-two FCI value in the common case, so the
  substitution does not apply); and the `std::bad_alloc` escape from
  `flush_pending` (the allocations are bounded to 4 MiB and every ABI boundary
  already has a catch-all).

## [1.41.0] - 2026-10-13

Remediation release: a full-tree code review (security, correctness, dead code,
architecture, conventions, CI) and the fixes for everything it found at
severity P1–P3. The theme is **gates that were not actually gating** — several
checks (CI version pin, TSan, export contract, worker tests, packaging) either
passed without testing anything or were never wired up at all.

### Security

- **CI supply chain**: the release job ran
  `curl …/anchore/syft/main/install.sh | sh` — an unpinned `main`-branch script
  into a root shell in the job that holds `contents`/`id-token`/`attestations:
  write` and mints Sigstore provenance. Pinned to the released `v1.54.1` with a
  verified SHA256; `actions/attest-build-provenance` is now SHA-pinned like
  every other action.
- **Worker inherits its own command-write end** (`src/sandbox`): the worker held
  a copy of the broker's `cmd_write`, so its `cmd_read` never saw EOF when the
  broker died — an orphaned worker blocked in `recv()`, holding the volume
  handle. The broker now marks its own ends non-inheritable; Windows passes the
  child's three handles through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, POSIX
  closes every other fd in the child. Regression test added.
- **Out-of-bounds read** in `percent_encode_invalid_utf8` on a truncated
  multi-byte lead byte (reachable from any archive entry name); the escaping
  loop is now clamped to the bytes present.
- **Integer overflow → unbounded allocation** in the tar reader: a base-256
  `size` near 2^64 wrapped the extent check and drove
  `std::vector(size)` past `length_error`.
- **gzip**: FHCRC compared the full 32-bit CRC against a 16-bit field (rejected
  every valid `gzip -H` file, now masked); the cumulative total-output cap was
  never enforced within a member; the member-count check was off by one; and
  FNAME/FCOMMENT were read one byte at a time (≈2×10⁸ syscalls on a 100 MiB
  header — algorithmic DoS, now chunked).
- **`ArchiveReader::test_entry` reported encrypted entries as verified** without
  decrypting them (fail-open for the recovery health check and the SFX
  self-test). It now returns false; the CLI already routed through the
  password-aware `test_entry_stream`.
- **`dll_api info()` had no `BusyGuard`** and raced the shared stream against
  concurrent `test`/`extract`.
- CSPRNG failure in the foreign-transcode staging name is no longer ignored;
  the SHA-256 HMAC key staging buffer is wiped; the gzip member-total cap and
  `LimitState` lifetime (was re-created per entry) are fixed.

### Fixed

- **The npm package could not be imported**: every glue module resolved
  `../dist/openrar.js`, which npm cannot package. The wasm build now emits into
  `wasm/js/dist/`, imports are `./dist/`, and `files`/`exports` include it.
- **`worker-host.mjs` threw `DataCloneError`** on `onProgress`/`signal`
  (functions cannot be structured-cloned): the documented progress/cancel
  options were uncallable. Host-only keys are stripped, progress is signalled
  as a boolean, `signal` aborts the host promise, and calls after
  `terminate()` reject instead of hanging forever.
- `wasm/js/index.mjs` called embind helpers that were removed in ABI v2 (both
  threw); rewritten against the real wrapper.
- `RAR_ERR_PARTIAL_OK` (a success code) was treated as `IO` by the wasm bulk
  extract, discarding successfully-extracted entries.
- `parseEntries` now bounds-checks archive-controlled path offsets; `safeRead`
  enforces `pointerInBounds` (previously defined and never called).
- The C# binding never compiled (a C# 8 switch expression against the
  netstandard2.0 default of C# 7.3) and the test project could not compile (no
  `InternalsVisibleTo`). Both build; P/Invoke strings are marshalled as UTF-8
  (was ANSI on .NET Framework); a `csharp` CI job runs the xUnit suite.
- Python wheel packaging declares `package-data` (the shared library was never
  bundled); `openrar_archive_list_free` is declared; a library-load failure no
  longer reports `NOT_RAR`; negative limits are rejected.
- `write_file_zone_id` no longer downgrades an existing unparseable MOTW mark.
- The decoder's live `fprintf`+`std::abort()` in the hot path is removed (fail
  closed via the `bool` return); recovery's throwing `std::filesystem::remove`
  uses the `error_code` overload.

### Changed

- **CI**: the TSan step no longer retries on failure (it masked nondeterministic
  races) or names a non-existent ctest target; `simd-validation` gates the
  release; default-deny `permissions`; `release-assets` no longer runs an
  unpinned script; `workflow_dispatch` fuzz duration is validated (was injected
  into the shell); `fuzz_inflate` actually runs; `msan` reports instead of
  silently passing; the version gate covers all five version copies.
- **Style debt paid down and enforced**: `tools/clang_tidy_check.sh` runs the
  naming rules (`.clang-tidy`) over every compiled TU on the gate leg — the
  enforcement CONTRIBUTING.md had always claimed. ~100 `k`-prefixed constants
  renamed to UPPER/lower snake, the `CdcFingerprintResult` enum is now
  `enum class`, file-scope tables are UPPER, `Prog`/`tui_cancel_*` are `g_`
  globals, and the AES macros carry the `OPENRAR_` prefix.
- Documentation drift corrected (ARCHITECTURE/SFX spec/README switches that did
  not exist, non-existent `win32acl.cpp`/`win32stm.cpp`).


## [1.40.5] - 2026-10-12

Benchmark-host steadying for the 1.40 line, and two encoding repairs. PATCH
is the commit counter on this line per `docs/versioning.md` (anchor `v1.40.0`),
so this is the fifth commit after it, not a count of defects.

### Fixed

- **Non-Windows CI had been red since v1.37.0.** Every Linux/macOS/arm64 leg
  failed to compile or to run; v1.39.0 and v1.39.1 shipped red. Seven distinct
  faults, none visible from a Windows host:
  - `two_phase_tests.cpp` and `fuzz_roundtrip.cpp` called MSVC-only `_putenv`
    with no platform guard.
  - `runbench` (Windows-only by `#error`) was declared as a target
    unconditionally; now guarded with `if(WIN32)`, matching `ren_iso`.
  - `decode_kernel_probe`'s unreferenced `replica_block_tokens` was fatal under
    `-Wunused-function` on the arm64 leg, the only leg building with `-Werror`.
  - `recovery_tests` pinned `prot == 3151`, an absolute archive offset that
    depends on the platform's header layout, and a final-chunk CRC recorded
    over a byte range ending at that offset. Both are now derived (the RR
    record's measured offset; the CRC of the deterministic source payload),
    with the surrounding geometry assertions kept and made relational.
  - macOS asserted `com.apple.ResourceFork` is never restorable, but on Apple
    hosts it is default-restore content-class metadata; the assertion was never
    platform-guarded.
  - The crash-hook child in `extraction_atomic_tests` was spawned with a bare
    `execl`, so it could not run under the cross-arch leg's emulator; it now
    goes through `OPENRAR_RUNNER` and resolves its target from `/proc/self/exe`.
- **Double-encoded UTF-8 in `src/format/header_writer.cpp`** — three comments
  had their em-dashes corrupted into mojibake (UTF-8 bytes re-decoded through
  the ANSI code page) since at least v1.11.0. Comment-only repair; a sweep of
  all tracked text files is otherwise clean.

### Added

- **Benchmark host steadying** (`tools/bench_run.cpp`): standby is held for the
  whole run (`ES_SYSTEM_REQUIRED`, display sleep deliberately not suppressed)
  so a long measurement cannot suspend mid-flight, and the Windows 11 **Power
  Mode** is moved to Best performance and restored on exit. This targets the
  Power Mode overlay (`PowerSetActiveOverlayScheme`), not the legacy power
  plan — they are independent on Windows 11, and the overlay API needs no
  elevation, so no UAC prompt is raised. The live power rail is detected: the
  API moves the AC overlay only, so a battery run reports that instead of
  silently doing nothing. Every run records what was applied in the report's
  `power` block. Flags: `--no-power`, `--keep-power`.

## [1.40.0] - 2026-10-11

Multithreaded decode correctness for solid archives with file-copy
references, plus a new self-contained benchmark bundle. The headline fix
closes a corruption that only appeared under the reference decoder's
multithreaded unpacker.

### Fixed

- **Solid + FILECOPY multithreaded decode corruption.** Solid archives with
  `-oi`/`-cdc` references no longer corrupt chain-member data under the
  reference decoder's multithreaded unpacker (`UnRAR t/x -mt5+` reported
  checksum errors on random members; `-mt1` was always clean). Two
  independent causes, both now corrected to match the reference encoder:
  - **Block table reuse removed.** The encoder no longer emits bit-7-clear
    (table-reuse) blocks. Reuse was wire-legal and tuned to our own
    decoder's slot model, but UnRAR 7.20's MT decoder corrupts any solid
    chain that contains both a reuse block and a zero-size REDIR
    (file-copy) member. WinRAR emits a table description on every block;
    we now do the same, so the bug cannot be hit. Costs a small ratio loss
    on repetitive input. This is now a normative encoder rule, not an
    implementation choice — see `docs/spec/03-compression-m1-m5.md`
    §Table lifecycle and §Reopening table reuse (which requires clearing
    every interop gate before reuse may be revisited).
  - **Solid run no longer breaks at FILECOPY entries.** The window now
    persists across references and the reference header carries the solid
    bit while a chain is active — the same layout the reference encoder
    emits (normative in `docs/spec/03-compression-m1-m5.md`).
- **SFX Setup directive reliability.** The SFX stub now resolves the
  `Setup=` target to a full path before spawning, so a bare
  `Setup=runbench.exe` no longer dies after the consent prompt; the
  extraction summary no longer prints system uptime as an archive duration.
- **Console rendering on OEM codepages.** VT glyphs no longer render as
  mojibake when the console is an OEM codepage.

### Added

- **Self-contained benchmark bundle** (`tools/make_bench_bundle.ps1` →
  `dist/openrar-bench.exe`): an SFX that packages `runbench.exe` plus the
  engine binaries and runs the full OpenRAR vs WinRAR vs UnRAR benchmark,
  writing a JSON report to `%USERPROFILE%\openrar-bench-results.json`.
  Nothing proprietary is committed — `rar.exe`/`UnRAR.exe` are copied from
  the local WinRAR install at package time and live only in the gitignored
  `dist/` tree.
- **Benchmark harness `--filter` flag** (`tools/bench_run.cpp`): run a
  labelled subset of the suite; child logs are self-describing and failure
  snapshots are captured for post-mortem.

### Changed

- **Extraction speed.** The containment parent-chain walk is now
  session-cached (quick win 1), removing repeated `stat` calls per entry.
- **Benchmark robustness.** Cross-verification retries once on a transient
  reference-decoder failure instead of reporting a bogus hash mismatch.

## [1.39.1] - 2026-10-08

Remediation of the v1.39.0 durability-batching release: the parallel
extraction path silently dropped the batch durability policy (slot readers
never received it, while the JSON report and banner claimed batch); test
fault-injection hooks lived in production code behind environment variables
(including `std::exit(99)`); and `tools/ren_iso.cpp` had a stack buffer
overflow (`char` buffer passed as `LPWSTR` to `GetVolumeInformationW`).
Also fixes the contained journal-create failure leak, the durability banner
stream, new `k`-prefixed constants, stale comments, and a boundary-sync
check that used the constant instead of the overridable member.

### Fixed

- **Parallel-path durability propagation.** `ReaderSlots::init`
  (`src/cli/main.cpp`) now receives and applies all reader configuration
  (durability granularity, decode threads, preserve-suid, mapped-scan,
  keep-broken) to every slot reader, not just the main reader. Previously
  `openrar x -db` on a multicore host ran entry durability on the parallel
  path while reporting `"durability":"batch"`.
- **Test hooks removed from production code.** The `OPENRAR_TEST_BATCH_CRASH_AFTER`
  and `OPENRAR_TEST_FAIL_JOURNAL_SYNC` environment-variable hooks are replaced
  by a runtime `set_test_hooks()` method (`src/io/extraction_journal.hpp`)
  that is always available but inert unless explicitly called. The
  `std::exit(99)` crash hook and sync-failure hook are no longer reachable
  from environment variables.
- **`tools/ren_iso.cpp` stack buffer overflow.** `char fsname[MAX_PATH + 1]`
  was passed as `(LPWSTR)fsname` to `GetVolumeInformationW`, which writes up
  to 260 wchar_t (520 bytes) into a 261-byte buffer. Changed to
  `wchar_t fsname[MAX_PATH + 1]`; removed unused variables that caused
  C4101 warnings.
- **Contained journal-create failure leak.** `register_temp_contained`
  (`src/io/extraction_journal.cpp`) now removes the journal file on all
  post-create failure paths (adopt, append, sync), matching the path-based
  `register_temp` behavior.
- **Durability banner stream.** The batch/entry durability banner
  (`src/cli/main.cpp`) now uses the same `(g_json_stdout_only ? std::cerr :
  std::cout)` conditional as the surrounding banner.
- **`k`-prefixed constants renamed.** `kBatchJournalLruCap` →
  `BATCH_JOURNAL_LRU_CAP`, `kBatchSyncBoundary` → `BATCH_SYNC_BOUNDARY`,
  `kNtFileRenameInformationEx` → `NT_FILE_RENAME_INFORMATION_EX`
  (CONTRIBUTING rule 6).
- **Boundary-sync check fix.** The batch-mode boundary check in
  `register_temp` and `register_temp_contained` now uses the overridable
  `batch_sync_boundary_` member instead of the `BATCH_SYNC_BOUNDARY`
  constant, so `set_batch_sync_boundary_for_test()` actually takes effect.

### Added

- **`test_batch_lru_eviction_occurs`** (`tests/unit/extraction_atomic_tests.cpp`):
  verifies LRU eviction actually unlinks the oldest journal when the cap is
  exceeded and all temps have been released.

## [1.39.0] - 2026-10-07

The durability-batching arc revised the extraction crash-consistency contract
with a two-level granularity: `entry` (default — the v1.24 contract, unchanged)
and `batch` (opt-in via `--durability=batch` / `-db`). The stored-path price was
decomposed into three measured components (temp flush before rename, per-entry
journal lifecycle, per-entry record sync), and the flush-after-rename =
flush-before-rename measurement locked the design away from boundary
data-flushes. Batch mode defers the journal record sync to a boundary (every
32 appends, LRU eviction, session teardown) and elides the temp-data flush —
data durability is the OS writeback's (reference-tool class). The atomic
no-follow rename is unchanged. An en-route finding fixed the non-contained
commit path: `SetFileInformationByHandle(FileRenameInformationEx, class 13)`
fails with GLE=87 on NTFS/Win11, so `commit_rename` now tries the NT call
(`NtSetInformationFile` class 65) first. Measured (v1.34 §3 protocol, min-of-4,
one session): stored sequential 1.99x, stored parallel 1.64x, text sequential
1.18x, text parallel 1.05x. Default-off; kill switch
`OPENRAR_NO_BATCH_DURABILITY=1`; `--json-summary` gains a `durability` field.
Records: `docs/v1.39.0-pre-analysis.md`.

### Added

- **`--durability=batch` / `-db` — opt-in batch durability granularity.**
  `ExtractionSession::set_durability_granularity`
  (`src/io/extraction_journal.hpp`) + `ArchiveReader::set_durability_granularity`
  (`src/archive/archive_reader.hpp`) + CLI parse (`src/cli/main.cpp`
  `--durability=batch` / `-db` / `--durability=entry` / `-db-`). Journal
  record sync deferred to a boundary (every 32 appends, LRU eviction under
  cap 64, session teardown); no temp-data flush; journals held for the
  session. Kill switch `OPENRAR_NO_BATCH_DURABILITY=1`. `--json-summary`
  gains a session-level `durability` field
  (`src/archive/extraction_report.cpp` `to_json`).

### Fixed

- **NT-first `commit_rename` — the non-contained commit path was silently on
  the `MoveFileExW` fallback since v1.24 on NTFS/Win11.**
  `SetFileInformationByHandle(FileRenameInformationEx, class 13)` fails with
  GLE=87 unconditionally on this host (measured by `tools/ren_iso.cpp`
  bisect); the NT call `NtSetInformationFile` (class 65) succeeds on the
  same handles. `FileStream::commit_rename` (`src/io/file_stream.cpp`) now
  tries the NT call first, keeping the kernel32 class-13 attempt and the
  `MoveFileExW` fallback behind it for genuinely unsupported filesystems.

## [1.38.0] - 2026-10-07

The decode-kernel arc's founding premise was tested before implementation and
measured false: the shipped 10-bit quick table + canonical slow path beats
every flat-table variant (full-flat 17-45% slower; lazy-page sweep degrades
monotonically — L1 working set, not branch count) and SIMD dispatch of the
serial symbol stream is declined with the same evidence. The v1.34-era
rebuild-trap arithmetic was corrected ~30x by measurement (+14.7 us/rebuild
vs shipped 10.1 us, about +5.6 ms per 64 MiB member). The measured levers
shipped instead: phase-1 record-emission slimming (span decode -8/-17/-25%
on text/exelike/random with a no-record control row; two-phase `-mt4`
ratios rose to 1.36-1.45x from 1.18-1.25x) and the filter-queue head cursor.
A wrap-split memcpy region read — 24x on its isolated micro-bench — measured
+16% end-to-end and was declined; the second integrated-vs-microbench
reversal this line has recorded. Independent format verification also
dissolved the Entry 23 BlockBitSize concern: our token-start-check reader is
reference-equivalent (question-log Entry 25). Decoder output is byte- and
chunk-identical; the encoder is untouched (pack-side rows byte-identical;
47/47 ctest; 25/25 interop). Records: `docs/v1.38.0-pre-analysis.md` +
`docs/v1.38.0-implementation-plan.md`.

### Changed

- **Phase-1 record-emission slimming in the two-phase span worker.**
  `decode_span` pre-reserves the record pool from the span's packed size
  (the G5 cap still bounds and fails on the same token — the check is a
  hoisted counter, representation only), accumulates literal runs in a
  255-byte stack buffer appended with one insert, and tracks record bytes
  incrementally (`src/compress/decompressor50.cpp` `decode_span`:
  `close_run`/`push_lit`/record push sites). Span decode measured -8%
  (text m3), -17% (exelike m3), -25% (random/stored) against the v1.37.4
  build with the untouched no-record replica as the session control; the
  warm-vs-cold allocation gap closed to zero, so the buffer-pool
  contingency was not built. Two-phase `-mt4` ratios re-measured with the
  slimmed workers: 1.36x (Rar-made m3 -md2m), 1.27-1.40x (Rar-made -md128m),
  1.45x (OpenRAR-made m3 -md2m) — from 1.18-1.25x in the v1.37.2 record.
- **Filter-queue head cursor.** `ApplyEngine::flush_pending` advances a
  consumed-prefix cursor and compacts once per flush call instead of paying
  an O(pending) `erase(begin())` shift per region; the push-side overlap
  check and the 65536 pending bound are preserved
  (`src/compress/decompressor50.cpp` `ApplyEngine::flush_pending`,
  `src/compress/decompressor50.hpp` `ApplyEngine::filters_head_`). Measured
  neutral at the tested scale (~16 pending regions); kept as the
  principled queue discipline.

### Declined (measured, recorded so nobody re-applies them)

- **Flat 15-bit Huffman tables (lazy-page and full).** Hash-verified A/B in
  `tools/decode_kernel_probe.cpp` against the real kernel's token stream:
  the shipped structure wins on every corpus (full-flat +17-45% span time).
- **SIMD dispatch of the symbol stream** (gather / dual-speculative /
  GFNI): the serial dependency chain and the table working set dominate;
  outside hardware analysis concurs (`docs/v1.38.0-pre-analysis.md` §5).
- **Wrap-split memcpy filter-region read**: 24x on the isolated micro-bench,
  +16% exelike sequential end-to-end — bisected, reverted, recorded
  (`ApplyEngine::flush_pending` keeps the per-byte ring walk).

### Documented

- **Entry 23's BlockBitSize item closed as an explicit non-goal with the
  corrected model**: the reference discipline is a token-start check — which
  is what our decoder already does (`decompress_internal` /
  `decode_span` `end_bit` gates); a byte-boundary reader would be strictly
  negative. Three oracle experiments recorded for any future re-opening
  (`docs/question-log.md` Entry 25).
- Gate 0 probe shipped as a non-test tool (`tools/decode_kernel_probe.cpp`,
  CMake target `decode_kernel_probe`); the divergence finder
  (`tools/decode_kernel_debug.cpp`) is diagnostic-only and intentionally not
  wired into the build.

## [1.37.4] - 2026-10-06

Entry 24 (`docs/question-log.md`): the multivolume add path defaulted the
compressor window to a flat 2 MiB regardless of method, so volume sets
inflated on data whose redundancy period exceeds 2 MiB — the perf corpus's
generated-code member packed 8.39 MB through `-m3 -v32m` where the
non-volume path packs 0.45 MB, and the canonical volume set measured
+19.15% over WinRAR's. Shipped measured: full perf re-run with the volume
rows re-recorded (set size −13.88%, delta vs WinRAR now +2.61%, every
non-volume row byte-identical), full gate green (Release build, 47/47
ctest, 25/25 interop stages including multivolume cross-extraction by
UnRAR.exe and Rar.exe). The nominal 1.37.3 is skipped: PATCH is the commit
counter since `v1.37.0` and the release commit counts itself
(`docs/versioning.md`), exactly as 1.37.1 was skipped.

### Fixed

- **The multivolume add path uses the method-tuned default window.**
  `add_file_to_archive_vol` resolved `dict_size == 0` to a flat 2 MiB for
  every method; it now resolves through the shared
  `compress::resolve_dict_window_size` table (`src/compress/
  compress_plan.hpp`) that `prepare_add_file` already uses, keeping the
  FCI snap and the pow2 file-size clamp (`src/archive/archive_mutator.cpp`
  `add_file_to_archive_vol`).
- **`-md1..15` on the volume path means the legacy 128 KiB scale, not
  bytes.** The volume path treated `-md 3` as a 3-byte window; both
  prepare paths now share the 1..15 legacy scale / 0 = method default /
  >15 exact bytes resolution (same sites; `src/cli/main.cpp`
  `resolve_effective_dict_size` delegates to the same helper).
- **Volume headers declare `unp_ver = 1` for non-pow2 or above-v0-ceiling
  windows.** The v0 COMP_INFO encoding cannot carry the dictionary
  fraction, so the writer silently floored such headers below the
  encoder's match horizon (the v1.21.2 corrupt direction). Mirrors the
  non-volume rule at both compressed-finalize sites
  (`src/archive/archive_mutator.cpp` `add_file_to_archive_vol`).
- **Solid continuations on volume chains never grow the window**: a member
  that continues a solid chain packs with the chain's prior compressed
  window when smaller — shrink-or-equal is safe under every decoder
  model, mirroring the non-volume single-window-per-run discipline
  (`src/archive/archive_mutator.cpp` `add_file_to_archive_vol`,
  header-only chain pre-scan + window clamp).
- `volume_tests` pins the shared table, per-method volume/non-volume
  header `win_size` agreement, the pow2 clamp agreement, the `-md` scale
  and `unp_ver` rows, a 3 MiB-redundancy-period regression through the
  volume path (within 1.2x of the non-volume pack), and the solid window
  clamp in both directions (`tests/unit/volume_tests.cpp`).
- `docs/invariants.md` §7 pins the single-table dictionary-window
  resolution rule and names the intentionally separate raw-codec ABI
  defaults (2 MiB DLL/WASM/C++ codec pairs, 4 MiB stream pair) — those
  are headerless surfaces, unchanged and byte-stable for embedders.

## [1.37.2] - 2026-10-06

The perf-check audit (extending `tools/perf_vs_winrar.py` with parallel
extraction rows) found the shipped v1.37.0 decode plumbing never delivered
the requested worker count, and that its own measurement harness could not
have observed that. Full gate green on the fixed tree.

### Fixed

- **`-mt` reaches the two-phase driver on extraction and test.** Both
  `ArchiveReader::decode_compressed` overloads consulted `decode_threads_`
  at the gate, but `decode_entry` re-gated internally with
  `requested_threads = 0` — every caller (CLI `-mt4`/`-mt8` included)
  silently got the D9 default of 2 workers. The requested count now flows
  into `decode_entry` (0 = unset → D9 default, 1 = sequential per F7,
  N clamped [2, 8]) (`src/compress/parallel_decode.{hpp,cpp}`
  `decode_entry`, `src/archive/archive_reader.cpp` both
  `decode_compressed` sites).
- **The sandboxed `t` worker receives the CLI count**: the CLI parent
  forwards `-mtN` through `OPENRAR_PARALLEL_DECODE_THREADS` before the
  broker spawn, and `-mt1` as the `OPENRAR_NO_PARALLEL_DECODE` kill
  switch (`src/cli/main.cpp` `forward_decode_threads_to_worker`).
- **The env override is real**: `resolve_workers` read
  `OPENRAR_PARALLEL_DECODE_THREADS` into a local that only gated the
  2-worker fallback — the var could disable but never raise the count,
  contradicting its own comment. Unset + env now resolves v < 2 →
  sequential, v in [2, 8] → v workers; an explicit `-mtN` still outranks
  the env (`src/compress/parallel_decode.cpp` `resolve_workers`).
- `two_phase_tests`: `decode_entry`-level rows pin `diag.workers ==
  requested` (2/4/8) and `-mt1` sequential; the gate matrix covers the
  corrected env semantics; the hostile-fallback row engages through the
  span-floor test knob (`tests/unit/two_phase_tests.cpp`).
- `perf_vs_winrar.py` section H now times extraction sequential AND
  parallel (openrar `-mt1`/`-mt4` on its own and the Rar-made canonical
  archive; unrar `-mt1`/`-mt4`; winrar `-mt4`) — the defaults-only rows
  were how the drift stayed invisible to the perf harness.

### Changed

- Measurement correction (the v1.37.0 harness drove the driver through
  the broken env var, so its M4 rows labeled `-mt4`/`-mt8` were 2-worker
  rows): true `-mt4`/`-mt8` re-measure 1.17-1.25x on the fixed build;
  the 2-worker D9 default is confirmed the best configuration on the
  2C/4T host. PERFORMANCE.md/README relabeled; correction addendum in
  the plan's M4 record (`docs/v1.37.0-two-phase-implementation-plan.md`).
- New finding filed as `docs/question-log.md` Entry 24: the multivolume
  add path defaults the compressor window to 2 MiB for every method
  (`add_file_to_archive_vol`) where the non-volume path uses the
  method-tuned default (8 MiB at m3) — measured +16% on the canonical
  corpus through the volume path. Scheduled as its own measured patch;
  the fix alters archive bytes and ships with its own interop round.

## [1.37.0] - 2026-10-06

Two-phase intra-entry parallel decode — the revised v1.37.0 arc per the
design-wall record (`docs/v1.37.0-design-wall.md` SS4 lever 1). Gate 0:
`docs/v1.37.0-two-phase-pre-analysis.md`; plan with the shipped-state M4
record: `docs/v1.37.0-two-phase-implementation-plan.md`. MINOR bump: the
patch counter resets at this tag.

### Added

- **Two-phase parallel decode for single members** (`-mtN`, N >= 2):
  a header-only pre-scan builds the block/table timeline; span workers
  decode symbol spans into operation records (the parse is stateless
  given the tables — Gate 0 SS0, verified structurally per token class,
  empirically by the parked scout's 141/141 block-state validation, and
  against the black-box scaling record); one applier consumes spans in
  order through the SAME apply engine the sequential token loop drives —
  sequential/parallel divergence is structurally impossible, and emission
  is byte- AND chunk-identical (`src/compress/parallel_decode.{hpp,cpp}`
  `should_use_parallel_decode`/`decode_entry`,
  `src/compress/decompressor50.{hpp,cpp}` `ApplyEngine`, `prescan_member`,
  `decode_span`, `OpRecord`, `apply_span_records`,
  `src/archive/archive_reader.cpp` `decode_compressed`).
- Decision-function gating: solid chains, multivolume members, encrypted
  entries, v1-flavor (>4 GiB window) members, and sub-floor packed sizes
  stay sequential (bit-identical path); `OPENRAR_NO_PARALLEL_DECODE=1`
  kill switch; `OPENRAR_PARALLEL_DECODE_THREADS` override; WASM/ILP32
  compile-out (`should_use_parallel_decode`).
- MT-vs-ST differential sweep in the roundtrip fuzzer: both engines on
  every generated archive (byte + chunk identity) plus hostile packed-
  stream mutations (fail-closed or fallback-owned verdicts)
  (`tests/fuzz/fuzz_roundtrip.cpp` `two_phase_differential`).
- `two_phase_tests`: pre-scan agreement + hostile rows (F1), R2 block-cap
  row, span-records identity across splits 1/2/3/4/8 with 257-at-span-
  start and dest-crossing rows [R8], driver gate matrix, MT/ST byte+chunk
  identity at threads 2/3/4/8, filter-bearing member identity
  (`tests/unit/two_phase_tests.cpp`).
- `tools/tokencensus.cpp` (Gate 0 probe, master path): token census +
  alpha measurement through the real phase-1 path; `tools/perf_two_phase.py`
  (paired-delta claim harness, v1.34 SS3 protocol).

### Changed

- `Decompressor50::ApplyEngine` extraction: the apply path (ring window,
  `copy_match`, filter queue, out-of-place transforms, flush cadence) is
  shared by the sequential token loop and the record applier — the M0
  refactor is behavior-neutral and frozen by the full gate
  (`src/compress/decompressor50.{hpp,cpp}`).
- ROADMAP/PERFORMANCE/README updated with the measured claims: 1.21-1.36x
  at `-mt4` on decode-bound 64 MiB text (2C/4T host), no-regression
  0.96-1.09x; the Gate 0 prediction (1.5-2.2x) missed for structural
  reasons recorded in the plan's M4 section (the end-to-end serial stage
  is apply+flush+CRC+write at 0.55-0.62 of sequential, contended on 2
  cores — reference parity within session noise).

## [1.36.16] - 2026-10-06

Solid-chain E8/ARM transform-base fix, found by the v1.37.0 (revised)
Gate 0 while probing the open questions parked in
`docs/v1.37.0-two-phase-pre-analysis.md` SS9 against the oracle.

### Fixed

- **E8/E8E9/ARM transform base carried the accumulated solid position**
  (`Decompressor50::decompress_internal`): `fe.file_offset` — the address
  fixup base the executable/ARM filters apply — was seeded from
  `base_at_entry` (the carried-window chain position), while the wire
  encodes filter offsets relative to the current member; the reference
  resets the transform base per member even on solid chains
  (oracle-verified: a Rar 7.20-made solid four-member archive with real
  DLL content engaging 78 E8 + 28 E8E9 filter tokens extracts byte-exact
  with the per-member base and CRC-fails on members 3-4 without it —
  never silent, always rejected by the CRC32 check). Never triggered by
  OpenRAR-produced archives (the encoder scopes filters to chain heads)
  and invisible to self-roundtrip tests by construction; spec 04's
  `solid_base + ...` wording corrected alongside
  (`src/compress/decompressor50.hpp` `member_start_`,
  `src/compress/decompressor50.cpp` filter-token site,
  `docs/spec/04-filters.md` Filter Signalling).
- Regression `solid-chain E8 transform base resets per member`
  (`tests/unit/solid_packer_tests.cpp`): a carried-window chain whose
  non-first members are PE-like (E8-filtered via `compress_buffer`)
  roundtrips byte-exact; verified to fail on the pre-fix decoder.
- Interop Track 18 `solid chain, filtered non-first member`
  (`tools/interop_gate.py`): Rar-made solid archive with an E8/E9-dense
  non-first member extracts byte-exact (OpenRAR + reference control);
  gate grows 24 -> 25 stages.

## [1.36.13] - 2026-10-05

Worker verify fix for members >= 64 MiB unpacked (the en-route P2 of the
v1.37.0 record; root cause and isolation notes in
`docs/v1.37.0-design-wall.md` SS5). Version note: the 1.36 line is the
highest MINOR released; the patch counter counts every commit on master
since `v1.36.0`, including the interleaved 1.35.0 release line, which
restores the strictly increasing version order this policy mandates.

### Fixed

- **Streaming BitReader mid-stream short refill** (`BitReader::refill()`):
  the next input chunk was fetched only when the 64 KiB staging buffer
  was completely drained, so an accumulator down to its last bits
  coupled with a buffer down to its last bytes returned a zero-padded
  peek MID-STREAM (zero padding is end-of-stream semantics). Whether
  that corrupts decoded output depends on the resolved Huffman code
  length, which is why the sandboxed-worker verify path (`t`) reported
  false FAILED with scattered single-byte corruption only on some large
  members while contiguous readers over the same stream were immune.
  `refill()` now loops - tops the accumulator to >= 57 bits, fetching
  successive chunks, and serves short only at the true end of stream.
  Regression: `bitreader_stream_tests` (streaming vs contiguous
  differential over an identical op sequence; fails on the pre-fix
  reader).

## [1.35.0] - 2026-10-04

RAR 7.x recovery-record parity + resource forks. Gate 0:
`docs/v1.35.0-pre-analysis.md` (conditional approval, directives D1–D16).
Research and black-box probe record: `docs/v1.35.0-rr-probe.md` (all claims
measured against Rar.exe 7.20 / UnRAR 7.20; independently reviewed against
outside format analysis with corrections re-verified on the wire).

### Added

- Recovery records now emit the shard-header state blob the reference
  repairer consumes as its erasure locator: per-data-chunk raw CRC-64
  entries (init 0, no final XOR, unpadded tail chunk) and
  `chunk_data_extent`, with a fixed zero seed — the record stays
  bit-for-bit reproducible and the reference validator and repairer accept
  and fully use it (`src/recovery/recovery_writer.cpp` `build_shard`,
  `add_recovery_record`; probe record §5 expC, T-ORACLE-1/2).
- `r` multi-erasure repair: a new localization tier reads the per-chunk
  entries and rebuilds any set of up to NR damaged chunks byte-exactly,
  where v1.33.5 repaired exactly one damaged unit; capacity is refused
  fail-closed (D6) and zero-entry legacy records keep the v1.33.5
  syndrome tiers unchanged (F7 pin)
  (`src/recovery/recovery_writer.cpp` `RecoveryWriter::repair`).
- Reference multi-physical record support: `r` reassembles the scale>1
  packaging (64 KiB physical chunk-shards, unscaled headers, per-slice
  entries; piece-count bounded, all-or-nothing validation) — damaged
  RAR 7.20 16 MiB-class archives repair byte-exact (T-ORACLE-4).
- Resource forks & FinderInfo: `-ox` captures `com.apple.ResourceFork` /
  `com.apple.FinderInfo` under the existing FHEXTRA_XATTR caps (over-cap
  values skip, never truncate); restore is default-on and Apple-hosts
  only (`src/archive/archive_mutator.cpp` `xattr_capturable`;
  `src/archive/archive_reader.cpp` `xattr_restorable`).
- `tools/scan_rr.py`: CRC32-validated RR-section probe — shard analyzer
  with CRC-64/XZ verification and packaging-shape classification, plus
  `--matrix` (writer-equivalence proof against the Cauchy/GF(2^16)
  convention).

### Changed

- Premise revision recorded: "WinRAR 7.0 changed the RR format" is not
  reproducible through the console oracle in any probed configuration;
  RAR 7.20's inline RR is the classic `{RB}` scheme, RS-core bit-equal to
  ours, and 0x11D is the RAR4-era GF(256) polynomial absent from RAR5
  containers (`docs/spec/05-recovery.md` corrected accordingly).

### Verification

- Wiped-build 45/45 test suites, ALL 24 interop gate stages, golden
  fixtures unchanged (non-RR archives byte-identical), oracle sweep
  T-ORACLE-1..5 green (Rar 7.20 `t`/`r`, UnRAR 7.20 `t`, both directions,
  scale 1 and 16 MiB). Verification record:
  `docs/v1.35.0-implementation-plan.md`.

## [1.36.0] - 2026-10-04

cv (foreign-format migration) now migrates symlink and hardlink entries to
RAR5 FHEXTRA_REDIR records instead of skipping them. Targets migrate
verbatim; extraction-time safety (absolute/escaping target refusal,
symlink-parent scan, spec-07 skip semantics) is unchanged and enforced by
the extractor. Hardlinks whose master did not migrate are skipped with a
`link_target_missing` report rather than emitted dangling.

Also carries the v1.34.0 extraction-throughput record (docs/): the measured
baseline (extraction ~2x behind UnRAR; decode is 84% of it), the negative
decode-micro-optimization result with the paired-delta/min-statistic
protocols, and the scoped levers (v1.37.0 MT decode driver, v1.38.0 decode
kernel rework, durability batching candidate in the pool).

### Added

- cv: symlink/hardlink migration with per-entry report rows and a new
  `migrated_links` result counter and summary line.
- Mutator: `prepare_add_symlink_from_memory` /
  `prepare_add_hardlink_from_memory` staging variants (times from
  caller-supplied foreign metadata; the unix HTIME fields are 32-bit).
- Gate 0 documents: `docs/v1.36.0-pre-analysis.md`,
  `docs/v1.34.0-pre-analysis.md`, `docs/v1.34.0-implementation-plan.md`.

## [1.33.5] - 2026-10-03

Close-out of the v1.33.1 threads: the length-3 admission floor is restored at
every method after the v1.33 Design B gate failed to reproduce, and the two
deferred investigation threads are resolved at the documentation level.

### Fixed

- **The length-2 admission floor is reverted.** The v1.33 gate claimed m1
  -1.49% / m2 -1.64% for admitting 2-byte matches at the shallow-finder
  methods; the re-gate measured +/-0.02% between floors on every corpus
  available (canonical payload, two 64 MiB text constructions, code-like
  text, random, zeros - byte-identical on random and zeros), and the floor
  measurably suppressed table reuse at zeros-to-random boundaries: floor 3
  recovers 8.3 KB and 167 reuse blocks on a 32 MiB heterogeneous member.
  `MIN_MATCH` stays 2 as the wire floor (slot 0 is legal); T10 pins the
  boundary admissibility and T12 now pins that no method emits the class.
  Emitted bytes change only on text-like inputs (bounded by the measured
  +/-0.02%) and improve on mixed-content members.

### Documented

- **Trailing-bits rule refined** (spec 06, question-log Entry 23): padding
  bits corrupt a block only when they complete a code in that block's table.
  Reference producers emit non-byte-aligned tails routinely (838 of 954
  blocks in a WinRAR sweep); our decoder stopping at the declared bit count
  is the conservative reader.
- **MT seed inheritance scoped** (question-log Entry 23): sharing table
  state across chunks is blocked by parallel chunk dispatch - inheritance
  needs serialization or speculative table commit - for a bounded payoff of
  ~361 B on zeros-format MT. Recorded as a scoped arc.
- **MT memory budget measured**: peak RSS on 256 MiB zeros at m3 is ~54 MB
  single-threaded and scales near-linearly with the 16 MiB chunk floor
  (195 MB at `-mt2`, 382 MB at `-mt4`, 502 MB at `-mt8`).
- `tools/scan_table_reuse.py` now reports the final-byte bit-count
  histogram.

## [1.33.0] - 2026-10-03

Table reuse: the encoder now omits a compression block's Huffman table
description when the decoder already holds exactly those tables, gated by
the decoder-slot seed rule that makes it interoperable with multithreaded
extractors. Emitted bytes change on run-heavy input (64 MiB of zeros:
3,616 -> 2,748 B single-threaded, 3,612 -> 3,109 B at `-mt4`). The wire
format is untouched: 30/30 oracle checks across UnRAR `-mt1/2/4/8` and
WinRAR at every size that previously failed, including members that force
a mid-member table change.

### Added

- Block-header table reuse with decoder-slot seeding: descriptions on the
  first 16 blocks of a member and again after every table-set change;
  reuse is unbounded between changes.
- Length-2 match emission at the shallow-finder methods (m1-m3): m1
  -1.49%, m2 -1.64%, m3 -0.04% on text; m4/m5 byte-identical.
- MT chunk floor of 16 MiB (2 x the seed length in block quanta) so a
  chunk amortises its re-seed: at `-mt4` zeros are ~14% smaller at 1.27x
  single-thread-equivalent throughput (peak RSS 382 MB on 256 MiB zeros
  vs 54 MB single-threaded).

### Fixed

- Match emitters reject unrepresentable (length, distance) pairs instead
  of silently clamping the base length - the clamp decoded to a different
  length than verified, a one-byte desync class.
- The parallel pipeline's sequential fallback read the whole chunk in one
  buffer; with the larger floor a small file was a single read and
  cancellation could never be observed mid-run. Reads are bounded at one
  block quantum.

### Changed

- Emitted bytes change for single-threaded run-heavy input and for all MT
  output. Decoded output is byte-exact; the wire format is untouched.

## [1.32.0] - 2026-09-30

Throughput scaling: the MT encoder is switched back on, and the reason it was
off is documented. Emitted bytes for `-mt>1` **change** (the wire format is
untouched; every stream still decodes under UnRAR and WinRAR, 24/24 interop
stages). Single-threaded output is unchanged.

The version number was re-purposed: v1.32.0 was first scoped as an
optimal-parse (cost-model token selection) arc. That was built, measured,
failed its gates and was removed; see ROADMAP.md "Descoped".

### Fixed

- **MT never ran for filter-free input.** `prepare_add_file` selected the
  parallel path with an inverted condition, and since the default filter mode
  is `Auto` the result was a double inversion: no filter detected meant
  *sequential*, and a filter detected meant *MT with the filter discarded*.
  Text, source and most data therefore got no multi-threading at all, while
  `-mc` parity was silently lost on the data that did. The comment above the
  code stated the opposite intent. The decision is now a named, directly
  testable function, and `test_parallel_path_selection` pins both branches —
  every previous test drove the pipeline directly, which is why this shipped.
- **The sequential fallback was not sequential.** The spool path built its
  fallback encoder with the *chunk* window instead of the full window, so
  "fall back" still lost every match spanning a chunk boundary.
- **Unbounded MT ratio loss, now bounded where it is detectable.** MT
  compresses chunks independently, so cross-chunk redundancy is lost and the
  loss is unbounded: a 4 MiB region repeated 8x costs **+698%** and runs 3x
  slower. MT is now declined on input that would pay it, which leaves the
  emitted bytes equivalent to sequential.
- **`tools/make_bench_payload.py` could not run on Windows.** It read sources
  with `errors="replace"` and wrote them back through the platform codec, so
  the canonical payload failed to generate outside a UTF-8 locale.
- **`${CMAKE_SOURCE_DIR}` broke FetchContent/add_subdirectory consumers**
  (issue #2). It resolves to the *consumer's* source tree: binaries landed in
  their checkout, two Python gates failed with `[Errno 2]`, and
  `js_error_mirror_parity` was silently never registered. Source paths now use
  `${PROJECT_SOURCE_DIR}`; the output root is a cache variable that is
  `${CMAKE_BINARY_DIR}/openrar64` under a subproject and unchanged
  standalone, because ~12 tools and CI hardcode `build/openrar64` and a bare
  swap would have moved the binary out from under preset builds.

### Known issues

- **Our MT loses matches that WinRAR's keeps.** On redundant input, 428,242 B
  vs 3,855,663 B on the benchmark payload's code third — a 9x regression
  against WinRAR's +0.005%. Bounded for corpus-shaped input by a redundancy
  probe, but not completely: `test_parallel_probe_known_gap` pins the residual
  with its measurement.
Root cause, measured by sweeping chunk size and nothing else: the loss was
  exactly proportional to the number of chunk boundaries (2 MiB chunks +800%,
  8 MiB +200%, a single chunk 0%). **Fixed in this release.** Each MT context
  is now seeded with the member bytes preceding its chunk
  (`min(dictionary_size, member_offset) - 1`), indexed into the hash but
  never emitted, with the rep state unset so no block opens with a
  rep-distance or 257. `-mt4` on the benchmark's code third went from
  3,855,663 B to 428,447 B (+0.05% over `-mt1`), and MT output on the
  canonical corpus is now byte-identical to `-mt1`. Our decoder was verified
  correct throughout (a WinRAR `-mt4` archive extracts byte-exact).
- Known follow-up: seeding is O(seed) per chunk, which costs clean-data
    scaling (2.0x → 1.71x) and makes MT a net loss on highly compressible
    input (0.69x on the code third, where WinRAR holds 1.54x). An optimisation
    to carry the match index across a worker's consecutive chunks was built
    and measured, and recovered no measurable time — see
    docs/v1.32-pre-analysis.md §8.8. Nothing is scheduled for it.
- The canonical benchmark corpus now DOES measure MT scaling (the redundancy
  probe that used to decline it was removed with the dictionary fix), and MT
  output on it is byte-identical to `-mt1`. See PERFORMANCE.md.

## [1.31.0] - 2026-09-29

Encoder Match Engine: the compression-quality arc. Two long-documented
performance losses are fixed, one is honestly characterized. Emitted
bytes change for `-m1`–`-m5` (wire format untouched; every stream
cross-verified by UnRAR 7.20 + WinRAR 7.20 — interop gate extended to 24
stages including a permanent slot-257 long-match legality track).
Gate 0 + decision records: docs/v1.31-pre-analysis.md,
docs/v1.31-implementation-plan.md.

### Added

- **Slot-257 run-collapse emission** (`src/compress/compressor50.cpp`):
  the encoder now emits LD symbol 257 (repeat-last-length) on exact
  continuations of the `(OldDist[0], LastLength)` thread — one Huffman
  symbol, zero extra bits. Zero-run/RLE-heavy data: **64 MiB of zeros
  packs 23,989 -> 3,514 bytes (-85.4%)**; the 8x zeros-ratio gap vs
  WinRAR collapses to 1.23x. Guarded by byte verification, exact-
  continuation (strict-equality) selection inside the existing rep-win
  branch, and the filter-region emission bound (T1-T5, T9 in
  tests/unit/compress_tests.cpp; streaming identity in
  tests/unit/stream_encoder_tests.cpp).
- **`compress_m5_matchfinder` bench suite** (tests/bench/openrar_bench.cpp):
  the m5 match finder's end-to-end kernel number, median-of-7 protocol.
- **Corpus fingerprints in perf results** (tools/perf_vs_winrar.py): the
  canonical corpus embeds the repo `src/` tree, so results.json now
  records per-corpus hashes — cross-era size comparisons are detectable
  instead of misleading.

### Changed

- **`-m5` match-finder walk depth 512 -> 128: 3.2x faster** (canonical
  85.2 -> 26.9 s) at +0.3% archive size. The full binary-tree finder was
  built, measured, and descoped per its pre-agreed gate (best variant:
  -8.9% time at 2.9x the cost of the depth cut) — the decision record,
  including the two measured finder corrections (body-insertion capping,
  best-length-capped probes), is docs/v1.31-implementation-plan.md M2.
  **`-m5` is now 1.38x faster than WinRAR 7.20** (v1.30: 2.3x slower);
  the m3 -> m5 effort slope drops from 9.7x to 3.3x.
- **`-m4` match-finder walk depth 128 -> 64: 1.6x faster** at +0.89%
  size, restoring the `-m3` -> `-m4` -> `-m5` effort ladder (8.4 s/54.14
  MB -> 16.2 s/53.41 MB -> 27.6 s/52.93 MB canonical) that the `-m5`
  change had collapsed.
- spec 03's encoder-heuristics table now notes that MaxChain/NiceLen/
  Lazy are reference-encoder values, not format; OpenRAR's shipped table
  lives in `Compressor50::init_match_params()`.

### Unchanged (honestly characterized)

- **`-m1` ratio (~17.6% behind WinRAR): structural.** The full sweep
  (chains 4/8/16 x nice 256/512 x lazy 0/1) found no candidate meeting
  "ratio gain at <= current runtime" — best: -1.63% size for +25% time.
  WinRAR's m1 advantage is its parse strategy, not effort; future-arc
  candidates recorded. `-m1`/`-m2`/`-m3` parameters and emitted bytes are
  unchanged from v1.30.4.

## [1.30.4] - 2026-09-28

### Fixed

- **WinRAR-created archives could list and extract incompletely**: the
  streaming scanner's QuickOpen fast-path (v1.8.0) trusted the archive's
  QO locator chain for entry enumeration; WinRAR 7.20's QO record for
  `-mt4` archives omits middle entries (all six zero-compressed files
  vanished from a 37-entry corpus). The chain is now validated for
  contiguity — each cached header must start exactly where the previous
  one ended — and any gap falls back to the authoritative linear scan
  (`qo_gap_fallback_tests` pins the fallback deterministically).
  Found by the new cross-extraction performance harness.

### Changed

- Sandboxed-worker hardening follow-ups: the Linux seccomp allowlist now
  permits `close` (FileStream dtors were getting EPERM on dup'd fds), and
  the Windows AppContainer worker runs under a kill-on-close Job Object
  with a 4 GiB memory cap (the v1.23 SFX containment pattern).

## [1.30.0] - 2026-09-27

OpenRAR 2.0 LTS: Enterprise Stability, Sandboxing & Universal SDKs — the
ABI-freeze arc. NO emitted RAR5 bytes change (Gate 0, docs/v1.30-pre-analysis.md
§0/§8: conditional approval + twelve directives; the 23-stage interop gate
and golden bytes ran unchanged through every milestone). Freeze
prerequisites 1–7 all landed with file:line or artifact evidence
(docs/v1.30-implementation-plan.md).

### Added

- **Sandboxed worker (SECURITY_ARCHITECTURE §5.1)** (`src/sandbox/`): the
  parse/decode engine runs in a sandboxed worker process — Windows
  AppContainer (per-run profile, empty capability set, CFG mitigation
  policy) / Linux seccomp-BPF allowlist (fail-closed install, memory
  family included, mmap/mprotect PROT_EXEC argument-filtered, RET_ERRNO
  denials) — while the broker holds every file handle and enforces every
  cap. The worker runs the SAME parser engine (no divergent parser);
  entry names never reach it (open_read_handle) and its only I/O is the
  channel pair + pread on the inherited volume. Proof-of-denial e2e per
  model (`sandbox_sandboxed_e2e_tests`: AppContainer write denial err=5;
  seccomp open/socket EPERM; volume grant usable; extract parity through
  the sandboxed worker; unsandboxed control). v1.29 directive met: TWO
  tested OS mechanisms.
- **Sandboxed `t`**: the test command runs through the worker where a
  model ships — byte-identical output and exit codes (pinned vs
  `--in-proc`); multi-volume sets and encrypted-with-password archives
  fall back in-process loudly (the interop gate's multivolume stage
  caught the missing scan-time refusal).
- **`--in-proc` switch + `OPENRAR_IN_PROC` env**: the in-process
  kill-switch (the OPENRAR_NO_MMAP pattern); the ONE decision function
  (`sandbox_mode_for`) consumes both.
- **Python & C# SDKs** (`bindings/`): `openrar` (PyPI layout, ctypes over
  the frozen C ABI — loader performs the ABI-version + feature-mask
  probes) and `OpenRAR.NET` (NuGet layout, P/Invoke); the normative
  cross-binding conformance suite runs as the `python_conformance` ctest
  gate against the built library (freeze prereq 3; the WASM v2 defects
  are the cautionary tale).
- **Attack regression corpus** (`attack_corpus_tests`): CVE-2025-8088
  traversal contained, CVE-2023-38831 spoofing exact-name extraction,
  CVE-2023-40477 hostile RR geometry refused, decompression-bomb caps
  fire mid-decode, hostile vint refused (freeze prereq 4).
- **Assurance legs**: ASan+UBSan and TSan PRIMARY CI legs; MSan
  best-effort (Linux/clang, non-gating, §7.2 revised); fuzz crash dedup
  (`tools/dedup_crashes.py`, signature buckets) + corpus persistence.
- **Supply chain** (freeze prereq 5): release SHA256SUMS, CycloneDX SBOM
  (syft), Sigstore keyless build-provenance attestations; release
  verification instructions in `SECURITY.md`.
- **ABI freeze enforcement** (freeze prereq 1; `docs/abi-freeze.md`):
  absolute-offset/alignof static_asserts for every public struct,
  `abi_layout_tests` (golden JSON + C-mode compile proof +
  feature-mask parity), `abi_export_parity` (58 exports ==
  canonical list), `js_error_mirror_parity` (JS CODE_MAP/union == C
  enum). The asserts caught a real frozen fact during the arc:
  `openrar_archive_info_t.recovery_size` is UNALIGNED at offset 12
  (pack(1), frozen since v1.6.0 — now documented).

### Changed

- **Library-mode containment made precise and testable** (§5.1, M2): the
  non-disableable floors (MAX_STREAM_OUTPUT, KDF lg2≤24, window caps,
  path containment) are pinned by named tests as unreachable by any
  embedder call; `set_limits`/ExtractionLimits documented as the
  CALLER's own budget layer (§7.3 embedder advisory normative in
  `docs/dll-integration-spec.md` §13 and `SECURITY.md`).
- **CLI switch debt closed** (M2.5, prereq 7): `-df`/`-dr`/`-dw` now
  parse and delete sources only after a fully successful batch write
  (Plain / Windows Recycle Bin / the documented wipe sequence; POSIX
  `-dr` degrades with a `W:`); `-tl`/`-tk[<date>]` apply the archive
  mtime on close (newest stored file / keep-original / UTC date). The
  README-vs-parser audit's debt set is now EMPTY. cv keeps its own
  verified-migration `-df` (the transcode suite caught the shadowing).

### Fixed

- `docs/dll-integration-spec.md` §5 error table synced with the shipped
  enum (`RAR_ERR_LIMIT_EXCEEDED` −15, the reserved −8/−10 slots).
- The assert-modal-dialog trap in new test suites: CRT assert routing
  now also covers _CRT_ERROR and disables the abort() WER dialog
  (`test_support.hpp`).

## [1.29.0] - 2026-09-27

Archive Migration & Transcoder - the split-surface arc: a new PARSED-byte
surface (ZIP / TAR / GZIP readers) with ZERO new emission code (Gate 0,
docs/v1.29-pre-analysis.md section 0/9 - the cv output is produced entirely
by the shipped writer pipeline; the interop gate and golden bytes ran
unchanged on every milestone, plus the new cv-vs-a differential control).
The ZIP CD-vs-LFH hardening (SECURITY_ARCHITECTURE 2.1) landed as a
RELEASE GATE: any mismatch outside the documented tolerated set aborts
with the structural exit code BEFORE any output exists.

### Added

- **RFC 1951 inflate** (src/compress/inflate.{hpp,cpp}): clean-room DEFLATE
  decoder serving ZIP method 8 and GZIP; strict RFC semantics (oversubscribed
  Huffman sets are hard errors, incomplete sets only for the documented
  distance special cases, invalid bit patterns never coerce to symbols);
  mandatory in-flight output cap wired to the caller's LimitState - no
  declared size is ever a bound (plan D5). Known-answer vectors from raw
  zlib streams (tests/unit/deflate_kats.inc) plus hand-crafted negatives;
  fuzz_inflate target for the nightly harness.
- **Foreign-format readers** (src/archive/foreign_*.cpp): one dispatch
  function (signatures first, TAR checksum probe last - plan D8); ZIP with
  EOCD/EOCD64/ZIP64, UTF-8+cp437 names, UT/NTFS timestamps (stream sub-blocks
  never restored, 4.3) and the CD-vs-LFH pre-flight comparison table (spec 11
  2.3); TAR with ustar + GNU long records + a documented pax subset (sparse
  refused per entry); GZIP with per-member CRC32+ISIZE and multi-member files
  migrating as ONE concatenated entry. Names flow through ONE composition
  pipeline (decode, slash normalization, percent-encode, sanitize_archive_path
  - plan D14); traversal shapes never reach an emitted archive.
- **`cv` - migrate a foreign archive into RAR 5.0**: staging pipeline reusing
  prepare_add_*/write_batch_add verbatim (CV-A1); archive-internal collision
  pre-check over the translated names (3.2); unconditional roundtrip verify
  (per-entry BLAKE2sp equality + count parity, D9); -df deletes the source
  only after a 100% verified migration with zero skips; -rr via the shipped
  RecoveryWriter pass; exit mapping per D1 (0 / 11 encrypted-refused /
  13 unparseable / 2 structural+io / 3 source CRC-truncation / 7 usage /
  10 nothing migrated, no output written); --json-summary schema v2 with the
  additive format/verified/source_deleted fields. Output-shaping switches
  (-s, -ts*, -v, -oi, -ep*, -z, ...) are refused with exit 7 (D7).
- **Interop gate Tracks 11-15**: cv ZIP/TAR/GZIP roundtrips verified against
  the UnRAR oracle byte-for-byte, the hostile-ZIP structural refusal (exit 2,
  no output), and 7z readability where installed (availability-gated).
- **New suites**: inflate_tests, foreign_format_tests, transcode_tests
  (34 ctest suites total).

### Changed

- **FILECOPY materialization is default-on** (rollover settlement, pre-analysis
  0.1): FHEXTRA_REDIR type 5 is an in-archive copy directive, not a filesystem
  link, so extraction no longer requires -ol (which keeps gating actual links:
  symlink/hardlink/junction types 1/2/4 stay default-deny). The v1.27 caps
  debit applies unchanged (archive_reader.cpp FILECOPY branch). A FILECOPY
  whose target cannot be materialized is now reported as a skipped entry with
  the filecopy_skipped flag instead of a silent fake success.
- **--json-summary schema v2** (plan D3): schema_version 2; x/e documents are
  field-identical to v1 (the transcode fields appear only on cv runs).

### Fixed

- **A failing MSVC test no longer opens modal dialogs**: the shared assert
  routing (tests/unit/test_support.hpp) also disables _CALL_REPORTFAULT and
  routes _CRT_ERROR to stderr - assert failures print and die under ctest.
- Deferred dir-meta mode assignment narrowed explicitly
  (archive_reader.cpp static_cast; MSVC /W4 C4244).

### Not implemented (truthful boundary)

- Foreign-format WRITE side (ZIP/TAR/GZIP emission) - deferred (CV-B).
- Legacy RAR (1.5-4.0) migration - DROPPED by user scope decision mid-arc;
  cv refuses the signature explicitly (the 5.3 VM boundary is provable by
  total absence).
- Foreign decryption (ZipCrypto refused by policy; AES-ZIP needs a SHA-1
  primitive) and cv -s/-v/-ts output shaping - see README Not yet.
## [1.28.0] - 2026-09-27

Interactive TUI & Benchmark Engine — the zero-format arc: NO emitted
archive bytes change (Gate 0, docs/v1.28-pre-analysis.md §0/§7 — the
`FHEXTRA_XATTR`/0x08 record set shipped in 1.27.0 stays closed; the
interop gate and golden bytes ran unchanged on every milestone). The arc
ships the SECURITY_ARCHITECTURE §7.1 terminal-injection RELEASE GATE, the
dual-progress TUI on top of it, the non-TTY degradation contract, and the
benchmark engine's reproducibility protocol.

### Added

- **Dual-progress TUI** (`src/cli/tui.hpp`): on TTYs, `x`/`e`/`t`/add render
  a width-clamped 4-line region — overall bar plus CURRENT-FILE bar with
  live within-file byte progress from the new reader disk hooks
  (`ArchiveReader::set_disk_hooks`: stored/compressed/encrypted/hardlink
  write loops). The renderer is a pure function (`render_tui(state,
  width)`) with UTF-8-safe truncation — a long name can no longer wrap and
  garble the redraw region (the shipped fixed-BAR_WIDTH renderer's latent
  bug). Single-writer rule: workers mutate state under one mutex and never
  render; 30 ms coalescing.
- **Interactive cancel**: ESC or `q` cancels cooperatively (raw-stdin
  keyboard thread, only when both streams are TTYs); `^C` maps to the same
  path via a handler installed ONLY inside TUI-active scopes — outside
  them, `^C` keeps the terminate semantics. Cancel = exit 255 (pinned
  user-break), `"aborted":true` in the JSON summary, remaining entries
  `unprocessed`, mid-file cancels abandon the temp (journal sweep stays
  exact). Terminal modes are restored RAII-style on every exit.
- **Benchmark engine v2** (`tests/bench/openrar_bench`): measurement
  protocol — 1 untimed warm-up pass + 7 timed passes (3 with `--quick`),
  result = median, spread = `(max−min)/median`; hardware disclosure (CPU
  brand, cores, OS, compiler) in output and JSON; `--json` prints ONLY the
  schema_version-1 document (humans move to stderr); `--strict` exits 1
  when a compute suite's spread exceeds `--spread-threshold-pct` (default
  5). New suites: `extract_throughput_store`/`_m3`, `add_throughput_m3`,
  `cdc_fingerprint`, and `cdc_three_number_store`/`_plain_solid`/
  `_cdc_packed` — the three-number reduction gate as a bench suite,
  packed through the CLI's batch pipeline (`CompressPlan` →
  `prepare_add_file` → `write_batch_add`); on the engineered corpus:
  store 16.78 MB > plain-solid 10.49 MB > CDC-packed 9.84 MB at spread
  0.0%. The 50 GB listing suites keep the v1.25 sparse harness (corpus
  build = the warm-up).
- **PROMPT state**: overwrite queries wipe the TUI region, park the
  keyboard thread and restore cooked stdin; the region redraws after the
  answer (fixes a shipped garble where the prompt printed inside the
  drawn region).

### Changed

- **Terminal-injection release gate (§7.1)**: every rendered name-shaped
  string passes the idempotent sanitizer AT RENDER — and the coverage
  audit's shipped gaps are closed: the archive comment (`l`) and
  `FHEXTRA_UOWNER` owner names (`lt`) rendered byte-raw until now;
  local-path `W:` lines (`cannot stat`/`cannot read`); the `p` command's
  error lines. Clean archives render identically; hostile bytes become
  `?` per category. VT capability now follows the SINK stream
  (`--json-summary` progress renders to stderr and probes stderr, not
  hardcoded stdout).
- **`--json-summary` output is always valid UTF-8** (RFC 8259): bytes of
  invalid sequences are neutralized as the ASCII `\uFFFD` escape (never
  the raw character); valid non-ASCII names pass through. The JSON still
  reports the ON-DISK name (the displayed ≡ extracted contract) — the
  terminal layer owns rendering safety, the JSON owns on-disk truth.
- **Non-TTY degradation is a pinned contract**: piped/redirected runs
  carry ZERO escape bytes, keep the per-file lines (stdout) and warnings
  (stderr), and exit identically to rendered runs for the same archive,
  flags and stdin state; `-q` silences human output; `-plain` never
  emits VT bytes.

### Fixed

- **The overwrite prompt garbled the progress region** (pre-existing):
  `ask_overwrite` printed inside the drawn 4-line block, corrupting the
  cursor-up redraw math for the rest of the run — the PROMPT state clears
  and redraws around it.
- **VT detection could disagree with the render sink** (pre-existing):
  capability was probed on stdout while `--json-summary` progress renders
  to stderr.

## [1.27.0] - 2026-09-26

Extended Attributes, Quarantine & MotW — the arc the Gate 0 format-legality
review cleared (docs/v1.27-pre-analysis.md §7): one new extra-record type
(`FHEXTRA_XATTR` 0x08, opt-in via `-ox`) that every stock RAR5 reader skips
without error, and a Mark-of-the-Web policy (`-oz`) that emits nothing into
the archive at all — propagation keys on the archive file's own transport
metadata with content generated locally (SECURITY_ARCHITECTURE §4.3). The
shipped Zone.Identifier-via-`-os` residue was closed in the same arc.

### Added

- **`FHEXTRA_XATTR` (0x08) extra record** (`src/format/headers.hpp`
  `ExtraType::Xattr`, `header_reader.cpp` parse branch, `header_writer.cpp`
  emission): `Size/Type/Flags(0)/Count` + per-attribute
  `NameLen/Name/ValueLen/Value` with opaque byte values. The type number was
  verified free against published format specifications and bitplane rar-research;
  record bounds (name 255 B, value 64 KiB, count 4096, 1 MiB per file) are
  shared constants (`FHEXTRA_XATTR_*`) used by reader validation, writer
  emission and capture. ANY malformed record (flags != 0, length violations,
  count overrun, trailing bytes, duplicate names) falls back to the v1.24
  unknown-extra VERBATIM capture — never a partial parse, never an abort.
  Canonical re-serialization keeps mutation roundtrips byte-identical.
- **`-ox` — extended-attribute capture** (`src/io/posix_xattr.{hpp,cpp}`,
  `src/archive/archive_mutator.cpp` `apply_xattrs`/`xattr_capturable`,
  `prepare_add_file`/`prepare_add_dir`/`prepare_add_filecopy`): Linux/macOS
  xattr access via the no-follow l-variants with bounded probe-then-read
  loops (Windows/WASM compile to stubs — the format layer stays
  cross-platform). Namespace allow-list: `user.*`, `security.*`,
  `trusted.*`, `com.apple.metadata.*` (macOS Finder tags ride here);
  `system.*` (the ACL side door), quarantine/provenance namespaces and
  resource-fork metadata are never stored. Over-cap attributes are skipped
  whole, never truncated; attributes sort by name for deterministic record
  bytes. Symlinks/hardlinks carry no records (an extracted hardlink shares
  the master's inode); FILECOPY references capture their own source's.
- **Extended-attribute restore** (`src/archive/archive_reader.cpp`
  `xattr_restorable` + post-commit apply + `PendingDirMeta` deferred path,
  `--xattr-security`): `user.*`/`com.apple.metadata.*` restore by default on
  the committed path (reader-level, like modes/mtimes — DLL extraction
  inherits it); `security.*`/`trusted.*` only with the explicit
  `--xattr-security` admin opt-in (the `--preserve-suid` trust-decision
  model); everything else never. Per-attribute failures (EPERM/ENOTSUP) are
  fail-soft — extraction status unchanged.
- **`-oz` / `-oz-` — Mark-of-the-Web propagation** (`src/io/motw.{hpp,cpp}`,
  `src/cli/main.cpp` `restore_children`): default ON (the fail-safe
  direction; WinRAR 6.23+ parity), `-oz-` disables. The archive file's OWN
  `Zone.Identifier` ADS (Windows) or `com.apple.quarantine` (macOS) is
  probed once per session — no path heuristics, no browser data; unparseable
  provenance fails safe to zone 3. Each extracted file receives a freshly
  generated `[ZoneTransfer]
ZoneId=N
` mark — HostUrl/ReferrerUrl
  never travel (pinned byte-exact) — and an existing stronger mark on the
  target is never removed or downgraded. Files only; redirs excluded.
  Surfaced as the `motw_propagated` JSON security flag.
- **Interop gate Track 10** (`tools/interop_gate.py`): an archive crafted
  from docs/spec/01-headers.md in pure python carries a well-formed 0x08
  record (three namespaces) plus a genuinely unknown 0x42 record; OpenRAR
  and the local UnRAR oracle both extract the payload byte-identically —
  the spec's "unknown record types must be skipped without error" contract
  verified against a stock reader.

### Changed

- **Zone-stream policy closure** (`src/archive/archive_mutator.cpp` `-os`
  capture, `src/cli/main.cpp` STM restore): `-os` no longer stores
  `:Zone.Identifier` (provenance is not content), and extraction skips any
  zone-named STM child BEFORE reading its payload — case-insensitive,
  `:$DATA`-normalized — regardless of producer, including WinRAR `-os`
  archives. Skips surface as a `W:` line + the `zone_stream_skipped` JSON
  flag. WinRAR's "restore archive-provided zone if more secure than host"
  algorithm is deliberately not implemented: attacker-chosen zone content
  never reaches disk in either direction (documented divergence,
  docs/spec/07-services.md).
- **`-oz` is a behavior change by design**: archives that themselves carry a
  transport mark now mark their extracted files by default (the safe
  direction). Unmarked archives extract exactly as before; `-oz-` restores
  the old behavior.

### Fixed

- **POSIX `-ow` owner capture silently dropped FHEXTRA_OWNER for regular
  files** (`src/archive/archive_mutator.cpp` `prepare_add_file`): the owner
  fields were applied to the MOVED-FROM local block after
  `out.fb = std::move(fb)` — only the dir/symlink/hardlink/filecopy paths
  were ordered correctly. Now targets the live prepared block; pinned by
  `test_owner_capture_survives_prepared_move`.
- **FILECOPY materialization bypassed the cumulative extraction byte caps**
  (`src/archive/archive_reader.cpp` rtype==5): the §5.4 consistency gap with
  the hardlink EXDEV fallback — an `-oi`-heavy archive could materialize
  unbounded bytes outside `LimitState` accounting. The copy now debits; the
  zero-cap refusal is pinned by `test_filecopy_debits_caps`.
- **`-oi3`/`-oi4` exit paths ran the post-add `-rr` dispatch against the
  nonexistent archive** (`src/cli/main.cpp`): the dispatch now checks the
  archive exists (`test_oi34_no_archive_no_dispatch`).
- **`test_dir_metadata_deferred` left its read-only directory behind**
  (tests/unit/extraction_fidelity_tests.cpp): unlink inside a write-protected
  directory fails for the owner, so the leftover tree poisoned every later
  run sharing the temp path (reproduced 14/15 on rapid iteration over a
  persistent /tmp; fresh CI environments masked it since v1.24). The test
  re-opens the directory before cleanup.

## [1.26.0] - 2026-09-26

CDC-Driven Solid-Chain Packing — the arc the Gate 0 format-legality review
cleared as Design A (docs/v1.26-pre-analysis.md §5): ordinary RAR5 solid
compression with packer-side ordering only. Reduction is window-bounded and
measured against a plain-solid same-window baseline (three-number gate);
every decoder — OpenRAR, WinRAR, UnRAR — reads the emitted archives natively
(interop gate Track 9).

### Added

- **`-cdc` — CDC-driven solid-chain packing** (`src/cli/main.cpp` switch
  dispatch; `src/compress/cdc_planner.{hpp,cpp}`): content-defined chunking
  fingerprints the batch inputs and orders high-affinity files adjacent
  within the solid chain. Implies solid mode and identical-file references
  (explicit `-oi0` wins); `-ver` is refused (versioned adds cannot be
  reordered); `-oi`/`-cdc` with `-v` refused fail-closed. Pack-time report
  `cdc: logical=X packed=Y window=W flag=[reordered|original-order]`
  (plan §1b directive 3); the three-number baseline gate lives in
  tests/bench, not at pack time.
- **CDC fingerprinting engine** (`src/compress/cdc_chunker.{hpp,cpp}`):
  FastCDC-style Gear-hash chunker with two-level normalization (min
  16 KiB, avg 64 KiB, max 256 KiB), fixed splitmix64 table — the same
  bytes always produce the same chunk list. `CdcStreamChunker` is the
  single implementation of the cut rules and `chunk()` delegates through
  it: block-wise feeds yield byte-identical chunk sequences (the CLOSED-P1
  no-drift-copies lesson), pinned by a 13-partition × 3-seed equivalence
  gate plus the `cdc_chunk_boundary_fuzz` locality gate.
- **Affinity planner** (`src/compress/cdc_planner.cpp`): greedy grouping
  over chunk-hash overlap — a file joins its best earlier partner when
  they share ≥ 30% of the smaller file's chunks (integer-permille math,
  smallest-index tie-break, deterministic at any `-mt`). Groups emit
  members in original order; 0-byte and sub-min-chunk inputs never match
  and keep original order (plan directive 7). Fingerprint index capped at
  2,000,000 entries (32 MiB, plan §1.2); cap hit → the tail keeps original
  order and the fallback is reported on stdout (directive 5 — no silent
  degradation). `OPENRAR_CDC_INDEX_CAP` may lower the cap for tests, never
  raise it.
- **Encoder-side solid window carry** (`src/compress/compressor50.cpp`
  `begin_stream(continue_window)`, `src/compress/stream_encoder.cpp`
  `pack_solid_*`, `src/compress/solid_packer.{hpp,cpp}`): the write side
  now mirrors the reader's carried-window decode (which has always
  honored FCI_SOLID) — fresh tables/tokens/CRC per file with the LZ
  window, hash chains, and rep distances carried across chain members.
  Until this release every encoder started from an empty window, so
  OpenRAR's solid archives were header-solid but never window-solid
  (self-contained encodes are carry-neutral, which is why round-trips
  still passed). Solid batches pack through one `SolidPacker` session
  (threads already forced to 1); the store fallback is FORBIDDEN for
  session members — a stored member's bytes never enter the decoder's
  window, so storing one would desynchronize the chain (block-codec
  overhead for incompressible members is a few per-mille). Fresh
  sessions, appends onto an existing chain, and entries after FILECOPY
  gaps pack self-contained — always safe by the suffix-aligned-window
  argument. `snap_window_to_fci_grid` moved to `compress_plan.hpp` so the
  packer's window and the recorded `win_size` share one copy.
- **`-oi` creation side — identical files as references**
  (`src/cli/main.cpp` switch parse + detection pass,
  `src/archive/archive_mutator.cpp` `prepare_add_filecopy`): the README
  `-oi[0-4][:<size>]` row is now true (plan §1b critical finding /
  Pillar 7.6 drift fix). Modes: 0 off, 1 silent, 2 list, 3 list+exit
  (no archive), 4 exit only when duplicates were found; default 64 KiB
  comparison threshold, `-oi:<size>` overrides. Detection: size buckets +
  streaming SHA-256 prefilter, then a full byte-compare confirmation —
  the archive never claims an identity a hash collision could fake. The
  first occurrence in the entry-name-sorted batch becomes the stored
  master; later identical files become `FHEXTRA_REDIR` type-5 entries
  with no data area.
- **Interop gate Track 9** (`tools/interop_gate.py`): `-cdc` and `-oi1`
  archives cross-decoded by the local WinRAR/UnRAR oracles
  byte-identically — carried-window solid streams and FILECOPY references
  are ordinary RAR5 to the reference decoder (CI falls back to
  self-roundtrip per the gate's oracle-availability contract).

### Changed

- **Solid-run breaking around FILECOPY references** (`src/compress/compress_plan.hpp`
  `breaks_solid_chain`): reference entries carry no data area, are never
  chain members, and the run BREAKS around them — the next data-bearing
  entry starts a fresh chain (plan §2.2). The prepare-side plan and the
  writer's re-plan share the semantics (a divergence would desynchronize
  the packer window from the header bits).
- **File mtimes are restored on extraction** (`src/archive/archive_reader.cpp`
  M3 wiring): files never received the archived mtime before (only
  deferred directory metadata did) — a parity gap found while wiring the
  timestamp clamp. Regular-file paths now apply the archived mtime to the
  extraction temp before the commit rename, with the shipped
  FHEXTRA_HTIME > utime > FILETIME precedence.

- **Solid chains are denser — deletion/replace refusals now cover any
  non-suffix member**: with window-solid packing the store fallback is
  forbidden inside the chain (a stored member's bytes never enter the
  decoder's window), so members that previously degraded to `method 0`
  and fragmented solid runs now remain compressed chain members. The
  suffix-only deletion contract (docs/invariants.md §1) therefore bites
  exactly where it always stated: only the run's last chain member (or
  the whole tail) deletes; a mid-chain delete is refused fail-closed.
  The writer-conformance suite's solid-delete subtest was aligned with
  this contract and now also pins the mid-chain refusal.

### Security

- **Timestamp clamping wired** (`MtimeBounds`/`clamp_mtime`, shipped v1.24
  with zero call sites until now): absurd archive mtimes clamp to the
  parameterized bounds (default 1970-01-01 .. 3000-01-01) at file commit
  AND in the deferred dir-meta build; clamps surface as the
  `timestamp_clamped` security flag in `--json-summary` plus a report
  line on stderr (security-arch §4.4 reconciliation, plan test 8).
- **Caps cross-check (§5.4)**: a CDC-packed carried-window solid stream is
  an ordinary solid stream at extraction — the cumulative
  `max_total_output_bytes` cap fires mid-stream exactly as for any other
  solid archive (plan test 6).
- **RR on CDC-packed sets (pre-analysis R3)**: recovery record + repair
  verified on a reordered carried-window solid archive — damaged packed
  data fails the integrity check, single-erasure repair reconstructs it
  from parity, members recover byte-exactly (plan test 7).

### Measured

- Three-number gate on the engineered similarity corpus of
  `tests/unit/cli_tests.cpp` (`cdc_reduction_report_three_numbers`, plan
  test 4; 5 × 1 MiB members sharing 75%-of-bytes base content, 1 MiB
  window): store 5,243,438 / plain-solid original order 4,226,802 /
  CDC-packed 3,672,842 bytes — the packer's ordering buys a further 13.1%
  below the same-window plain-solid baseline, on top of the solid gain
  over store. Reduction is window-bounded by construction (Gate 0 §3):
  results are corpus-dependent and claimed per corpus only.

## [1.25.0] - 2026-09-26

Memory-Mapped Read Engine (Re-scoped): listing, header-scanning and
random-read gain a memory-mapped engine (SECURITY_ARCHITECTURE §5.2
normative scope — extraction inputs stay buffered), behind the same
fail-open contract as the rest of the engine.

### Added

- **Mapped read engine** (`src/io/mapped_file`): read-only mapping with an
  open-time size pin (truncation-aware pre-flight) and fault-guarded
  bounded reads — Windows SEH leaf converts access violations/in-page
  errors into clean short reads; POSIX bounds every access against the
  mapped length with a fresh `fstat` (no signal handlers, per §5.2).
  `io::ReadSource` — a minimal random-access read interface implemented
  by both `FileStream` (buffered) and `MappedFile` — lets the header
  scanner run unchanged on either engine (zero scanner duplication).
- **Mapped scanner wiring** (`select_volume_source`): the single
  mapped/buffered decision function picks a mapped view per volume when
  enabled and mappable, buffered fail-open otherwise; the view is
  scan-scoped and released before payload/extraction reads. `--no-mmap`
  / `OPENRAR_NO_MMAP=1` force the buffered engine; `OPENRAR_DEBUG_MMAP=1`
  makes fallbacks visible.
- **Random-read region export** (`OPENRAR_ABI_FEATURE_MMAP` bit 16 +
  `openrar_archive_handle_read_entry_region`): random-read region of a
  stored entry's payload, mapped view per region when available, buffered
  pread otherwise; encrypted/compressed entries refused; whole-payload
  ranges CRC/BLAKE2sp-verified, partial ranges unverified by contract.
- **Listing benchmark** (`openrar_bench`): sparse ~50 GB corpus (100k
  stored entries × 500 KiB holes, FSCTL sparse-marked on Windows) listed
  with the mapped engine vs the buffered engine; volumes refusing the
  FSCTL (ReFS: ERROR_INVALID_FUNCTION) skip the full-scale corpus, and
  the full-scale run happens on the CI ubuntu leg (ext4 sparse native).

### Changed

- **Scanner source abstraction**: `HeaderReader::read_block_raw` now takes
  `io::ReadSource&` instead of `io::FileStream&` — existing `FileStream`
  call sites compile unchanged; the mapped engine is a drop-in source.

## [1.24.0] - 2026-09-25

Extraction Containment & Integrity — the extraction pipeline itself, the
surface every crafted-archive attack actually hits, rebuilt to be *provably
correct*: syscall-level path containment with write-through-handle atomic
extraction, archive-internal collision rejection, a machine-readable
per-entry JSON report, and metadata fidelity. Risk Register item 2 (the
largest refactor of the arc) closed.

### Added

- **Syscall-level path containment** (§4.1, `src/io/containment`): string
  sanitization is defense-in-depth only; primary containment is the OS
  syscall chain. Every archive-controlled directory component is opened
  (or created) no-follow from a pinned root handle — Windows: NtCreateFile
  relative to the verified parent with FILE_OPEN_REPARSE_POINT and a
  per-component reparse-point rejection; Linux: openat2
  (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) via direct syscall with a cached
  availability probe, and an openat walk fallback (O_NOFOLLOW per
  component) whose final anchor is verified against the kernel-resolved
  root path (/proc/self/fd; F_GETPATH on macOS). An LRU cache (64) of
  verified directory handles amortizes the walk; cache hits skip the walk
  but never the final containment assertion
  (GetFinalPathNameByHandleW, \\?\-canonicalized both sides).
- **Write-through-handle atomic extraction** (§3.3/§4.1, `src/io/
  extraction_journal`): every payload write path (stored, compressed,
  encrypted, in-memory, multi-volume) writes to a crypto-random
  `<name>.<128-bit-hex>.tmp` in the destination directory and commits with
  an atomic no-follow rename cascade — Windows: POSIX-semantics
  FileRenameInformationEx via NtSetInformationFile (symlink leaf replaced,
  never followed; READONLY respected); Linux: renameat2(RENAME_NOREPLACE)
  with arch-slot fallbacks; macOS: renamex_np(RENAME_EXCL); POSIX
  fallback: link()+unlink(). A failed commit never leaves the destination
  touched (READONLY destinations fail the commit, plan test 14).
- **Per-directory journal manifests** (§3.3): every destination directory
  the run touches gets a `.openrar_journal_<pid>_<time>_<nonce>.tmp` under
  an exclusive advisory lock, with durable-first record ordering (the
  record is fsynced before the temp exists) and per-record CRC32. Journals
  close+unlink at zero in-flight temps, so descriptor use is bounded by
  extraction parallelism, not tree size. The startup sweep replays only
  unlocked journals and only deletes records that (a) lie in the journal's
  own directory and (b) match this build's exact temp shape — closing the
  forged-journal attack a naive sweep design would allow.
- **Archive-internal collision detection** (§3.2, gate 2,
  `src/archive/collision_detector`): the final merged entry list (service
  headers filtered) is checked for duplicate-identical names, simple
  case-fold collisions (Readme vs README), NFC normalization collisions
  (NFC vs NFD café), and file-vs-directory prefix conflicts — before
  anything is written. The CLI aborts with the structural exit code; DLL
  and WASM refuse implicated entries identically.
- **Unicode 15.1.0 tables** (`src/unicode`, ~48 KiB binary): simple case
  folding, canonical decompositions, composition pairs and combining
  classes generated by the checked-in `tools/gen_unicode_tables.py` from
  pinned UCD files (SHA256-verified); Hangul handled algorithmically.
  The Unicode version is surfaced by the collision detector.
- **`--json-summary[=path]`** (§3.1/§5): machine-readable per-entry
  extraction report — statuses extracted|modified|skipped|failed|
  unprocessed, human reasons, machine security flags (name_escaped,
  traversal_attempt, ...), abort semantics (entries processed before an
  abort keep their real status, the rest finalize as unprocessed). Without
  a path, ALL human output (banner, per-file lines, prompts, progress)
  routes to stderr and stdout carries only the JSON object; with a path,
  the JSON is written there.
- **Undecodable-name escaping** (§4.3): invalid UTF-8 byte sequences in
  entry names are percent-encoded (%XX, uppercase hex) inside the
  sanitizer — the escaped name IS the on-disk name, reversible by
  hex-decoding, reported with the name_escaped flag. POLICY CHANGE: the
  header parser no longer rejects invalid-UTF-8 names (previously whole
  archives with such entries were unreadable); they are admitted
  byte-losslessly and escaped downstream.
- **POSIX mode restoration with privilege-bit masking** (§4.3/§7.1):
  archived unix modes are restored umask-bounded (thread-safe cached
  umask — no transient umask(0) windows during parallel extraction);
  SUID/SGID/sticky are masked unless the explicit `--preserve-suid` admin
  opt-in is given. Modes are honored only when the producer stored a real
  st_mode (file-type bits 0170000 present) — DOS-style attribute blobs
  would otherwise become garbage restrictive modes.
- **Deferred directory metadata** (§7.4): directory (mode, mtime) pairs
  stack per extraction session and are applied bottom-up (deepest first)
  after all writes complete — directory mtimes survive child writes and
  read-only directories receive children while permissive. The CLI
  applies at run end; DLL/WASM calls apply previous-call metadata at each
  call start and flush at handle close, so restrictive modes never lock
  out children arriving in later calls.
- **Unknown-extra preservation** (§7.3): unrecognized extra records are
  captured verbatim (type vint + size vint + payload) into
  `FileBlock::unknown_extras` and re-serialized byte-identically during
  mutations — a roundtrip through OpenRAR never destroys data a newer
  producer wrote.
- **Extraction test suites** (blocking gates): extraction_atomic_tests
  (journal lifecycle, orphan sweep validation, no-clobber/read-only
  commits, flat-CWD key consistency), extraction_containment_tests (gate
  1 TOCTOU fault-injection: symlink target race, mid-path junction,
  rename-leaf symlink, fallback-forced double pass, 8.3 aliases;
  Linux runs every suite twice — openat2 and the forced walk fallback),
  collision_matrix_tests (gate 2: detector matrix, CLI exit-2 aborts with
  no partial output, service-header exemption, multi-volume span),
  extraction_report_tests (stdout purity, displayed ≡ extracted,
  percent-encoding roundtrip), extraction_fidelity_tests (SUID stripping,
  hardlink session scoping with link-count/inode oracles, deferred dir
  metadata), unknown_extras_tests (mutation roundtrip).

### Fixed

- **No-match extractions exited 0** (found during M4): the
  `return EXIT_NO_FILES` for a command that matched no files had been
  mangled into a comment since v1.21.2 — `x` with a mask matching nothing
  exited 0. Restored, placed before the -o- pre-filter so runs whose
  every target was skipped still exit 0 with each entry reported as
  skipped.
- **NTFS POSIX-semantics rename no-op over symlink leaves** (found by the
  gate-1 suite): FileRenameInformationEx reports SUCCESS without
  replacing when the target leaf is a reparse point whose target exists —
  the source temp is consumed and nothing changes. The commit detects the
  reparse leaf (anchored, no-follow) and unlinks the link object itself
  before the rename; NoClobber treats an existing link as a clean
  collision.
- **kernel32/NT information-class split** (found by the gate-1 suite):
  SetFileInformationByHandle rejects handles it did not create
  (ERROR_INVALID_PARAMETER for NtCreateFile-produced handles), and its
  class value 13 is FileDispositionInformation on the NT side — passing
  it there silently deletes the source file. The containment commit calls
  NtSetInformationFile with the correct NT classes (65 rename, 64
  disposition) directly.
- **Directory-handle rights for anchored renames** (gate-1 finding):
  walked directory handles carry FILE_ADD_FILE/FILE_ADD_SUBDIRECTORY and
  a full share mode — a too-restrictive share blocked every later
  write-intent open of the same directory.
- **Stale DLL error messages**: durable_write_to's failure paths now
  name the cause (temp creation vs atomic commit) instead of leaving the
  previous operation's error string in place.
- **Debug-CRT modal dialogs hung ctest**: test mains route _CRT_ASSERT
  and _CRT_ERROR to stderr and clear _CALL_REPORTFAULT — an assert prints
  and exits instead of popping a modal dialog forever.
- **Lost directory-creation races** (gate-1 finding): the containment
  walk's mkdir protocol reopens the winner's directory on
  STATUS_OBJECT_NAME_COLLISION, so parallel extraction (CLI -mt4 into a
  fresh tree) no longer fails on the first child of a just-created
  directory.

### Changed

- **Links are default-deny** (§6.1): symlinks, junctions, hardlinks and
  filecopy entries extract only with the explicit `-ol` opt-in
  (previously enabled by default). Opt-in remains decoupled from path
  resolution: even with links enabled, absolute/escaping links are
  rejected and every regular-file write goes through the containment
  walk. Hardlink targets must be files created in the same extraction
  session (§6.3) — a hardlink to any pre-existing user file is skipped.
- **Cross-device hardlinks fall back to a debited copy** (§7.2):
  EXDEV/ERROR_NOT_SAME_DEVICE falls back to a chunked copy whose bytes
  debit against ExtractionLimits::max_total_output_bytes; excess aborts
  the entry.

## [1.23.0] - 2026-09-24

Advanced SFX Scripting & Installer Directives, security-first per Security
Architecture §6: the directive engine ships with its full consent framework,
TempMode hardening, and runtime process policy in a single release.

### Added

- **SFX directive engine**: the Default.SFX stub parses the archive comment
  (`src/sfx/sfx_config`) for `Setup=`, `Presetup=`, `Delete=`, `Shortcut=`,
  `Silent=`, `Path`, `Overwrite`, `Title`, `Text`, `License`, `TempMode` and
  executes them through the phase pipeline
  (Presetup -> extraction -> Setup -> Delete -> TempMode cleanup). Unknown
  keys are counted and ignored (forward compatibility); malformed or
  oversized comments disable directives without aborting extraction.
- **Consent framework** (§6.1): every side-effecting directive requires
  explicit consent through one shared decision function
  (`src/sfx/sfx_consent`) consumed by both SFX modules. Default focus is
  always "Don't Run"; batch run-all/deny-all is per directive type; a hard
  per-run prompt cap (8) aborts the run with exit 2; non-interactive stdin
  denies without prompting. Prompts display the verbatim command line and
  the resolved absolute executable path.
- **TempMode hardening** (§6.1): extraction targets are
  `OpenRAR-<128-bit-hex>` directories under the temp root with owner-only
  permissions (0700 / owner DACL), created per run and cleaned up after
  `Setup`. No pattern-matched sweeps (§3.3).
- **Runtime process policy** (§6.2): directive programs spawn contained —
  Windows: Job Object with kill-on-close, 2 GiB per-process memory cap, 64
  active-process cap, ACG mitigation policy; POSIX: own process group with
  CPU/address-space/process-count rlimits verified pre-exec and PDEATHSIG on
  Linux. A containment-setup failure refuses execution (never spawn
  uncontained). AMSI scans the command line as defense-in-depth; a flagged
  verdict raises an additional warning prompt (default Don't Run), and AMSI
  unavailability is the documented fail-open.
- **Compiler mitigations**: both stubs build with CFG; the SFX process
  applies dynamic-code protection at startup; POSIX builds get
  `-fstack-protector-strong` (via the shared hardening flags).
- **`-sfxnoexec` kill switch** (flag + `OPENRAR_SFX_NOEXEC=1` env):
  extraction only — every directive is suppressed AND the suppression is
  reported with a count.
- **WinGUI.SFX**: native-dialog SFX stub (Windows, windowed subsystem)
  sharing the parser/consent/containment engine; MessageBox consent chain
  with the Don't-Run default focus.
- **Sandbox e2e suite** (blocking gate 2): runs the real Default.SFX stub on
  converted directive archives with scripted stdin — consented run, Don't-Run
  default focus, -sfxnoexec suppression + reporting, prompt-cap abort (exit
  2), and directive-free extraction. `OPENRAR_SFX_FORCE_INTERACTIVE` is the
  documented automation hook for scripted consent; CI/CD uses -sfxnoexec.

### Fixed

- **convert_to_sfx did not mark the module executable on POSIX** (found by
  the sandbox e2e suite on its first Linux run): the converted SFX carried
  the umask-derived 0644 mode and could not run. The owner-exec bit is added
  before the atomic commit. No-op on Windows.

### Changed

- **Silent directives suppress progress UI only** — consent prompts always
  appear; `Silent=2` runs unattended only after consent.
- **SFX overwrite policy** follows §3.2: archive directives may only
  de-escalate (skip-existing); overwrite-all requires the escalation consent
  prompt and otherwise falls back to per-file Ask behavior.

## [1.22.0] - 2026-09-23

Hardware vectorization + security baseline sweep: the RS16 `.rev` parity
fold and match-length kernels now dispatch to AVX-512/GFNI (x86) and NEON
(AArch64), measured natively; the security baseline sweep (safe-integer
math, terminal sanitization, KDF caps) is complete; the P1 roundtrip
divergence that blocked this gate shipped fixed in 1.21.25.

### Added

- **NEON RS16 fold kernel**: the Cauchy parity fold now dispatches to an
  AArch64 NEON path alongside the x86 GFNI kernel. Each byte × 16-bit
  constant product is a GF(2)-linear byte map, which splits over input
  nibbles into four 16-entry byte tables applied with `vqtbl1q` — 16 words
  per iteration from two loads, one deinterleave pair and eight table
  lookups. Bit-exact by construction (tables built from the same `gf_mul`
  the scalar fold uses), so no runtime calibration is needed; Advanced SIMD
  is architecturally mandatory on AArch64, making compile-time gating the
  whole dispatch. Design note: the roadmap's original `vmull_p64` sketch
  was replaced — a carry-less byte × degree-15 product needs a multi-step
  reduction mod P, so lane math only pays off for 32/128-bit fields (CRC,
  GHASH); for degree-16 constants the nibble-map lookups are fewer
  instructions per byte than any PMULL arrangement.
  `test_rs16_neon_bit_exactness` pins dispatched == scalar over 10 block
  classes x every Cauchy coefficient (exercised for real on the ARM64 CI
  legs).

- **Terminal-sanitization hardening (security sweep)**:
  `sanitize_for_display` now decodes UTF-8 and replaces, per category:
  C0/DEL (ESC-led CSI/OSC injection), C1 controls incl. the 8-bit CSI
  U+009B, invalid UTF-8 (bad leads, lone continuations, overlongs,
  surrogates, truncated tails — one '?' per byte so terminals cannot be
  pushed out of UTF-8 state), and bidi/direction attackers (RLO/LRE
  U+202A..202E, isolates U+2066..2069, LRM/RLM, line/paragraph
  separators, soft hyphen). Valid non-ASCII text passes through
  byte-identical. `test_sanitize_for_display` pins every category with
  negative tests.
- **Safe-integer-math audit (security sweep)**: verified the untrusted-
  value arithmetic surface end to end — `read_vint` is bounded at 10
  bytes with a tested 64-bit overflow contract; the header parser's size
  arithmetic uses subtractive bounds (`size - offset`) and an explicit
  overflow-safe clamp for locator records; body sizes are capped (2 MiB
  headers, 64 MiB locator payloads, 256 MiB heap extracts);
  `read_le32/64` are byte-wise (alignment-UB-free). The additive-check
  forms are already the overflow-safe ones; routing them through
  `__builtin_*_overflow` helpers would be churn without a safety gain.
- **Kernel benchmark harness** (`tests/bench/openrar_bench.cpp`, wired as
  an informational CI step on native-hardware legs): deterministic
  corpus, full-cap periodic compare (throughput, not early-exit),
  best-of-3, grep-able output. Measured natively in CI:
  RS16 `.rev` fold — **GFNI 19.19× scalar** (55.4 GiB/s, ubuntu runner)
  and **NEON 5.72× scalar** (14.6 GiB/s, macOS Apple Silicon); the
  5–10× roadmap claim is met and, for GFNI, exceeded. Match-length:
  **AVX2 2.68× scalar** (79.5 GiB/s), SSE2 1.78×, NEON 0.77× on Apple
  Silicon (the scalar loop is auto-vectorized there). AVX-512 match
  kernel numbers remain SDE-only (labeled non-normative) until native
  Ice Lake+ silicon appears in a measurable position.

- **PBKDF2 `lg2_count` ceilings pinned at both header paths** (security
  sweep): every KDF derivation site refuses `lg2_count > 24` —
  `HeaderCryptReader::init` / `HeaderCryptWriter::init_existing` for
  encrypted headers, and the entry-KDF gate for per-file FHEXTRA_CRYPT.
  `test_kdf_cap_pinned` drives a hand-built hostile file header with a
  valid CRC and `lg2_count = 25` through the full reader (fail-closed
  RAR_ERR_UNSUPPORTED_FEATURE, no derivation, no hang), pins 25..255
  refused and 24 accepted on the HEAD_CRYPT gates, and mirrors the
  boundary on the writer side.

- **Raspberry Pi / ARM Linux release packages (64-bit)**: the aarch64 QEMU
  leg now publishes its artifact, so releases gain a `linux-gcc-arm64`
  platform package (Raspberry Pi 3/4/5 on 64-bit Raspberry Pi OS). The arm
  legs run with warnings-as-errors, and the NEON RS16 kernel activation is
  asserted there rather than left implicit. 32-bit ARM (armv7) was
  evaluated and deliberately not packaged — modern 64-bit only is the
  platform policy (wasm32 remains the one ILP32 target, as the Emscripten
  product surface). The evaluation still paid for itself: it surfaced a
  class of ILP32 truncation bugs shared with the existing 32-bit code
  paths — `ALLOC_LIMIT` and `RAR_DICT_ALLOC_LIMIT` (64 GiB constants)
  truncated to 0 on a 32-bit `size_t`, `select_unpacker()` lost the
  oversized-dictionary signal to the same cast, and `pack_entries()`' u32
  width guard wrapped before it could fire. All are fixed, with
  `static_assert`s turning any recurrence into compile errors, and the
  compressor's window cap now mirrors the decompressor's 1 GiB ILP32
  limit so wasm32-produced streams stay decodable in-family.

## [1.21.25] - 2026-09-22

Core-codec correctness release: closes the OPEN P1 roundtrip divergence that
blocked the v1.22.0 gate, aligns every decompress-side window default with
the compressor's, and ships the v1.22.0 SIMD groundwork already merged to
master since v1.21.2.

### Fixed

- **P1 roundtrip divergence (fuzz iteration 727; nightly cross-validation
  abort at pos 12364)**: `compress_buffer()` derived its filter pre-transform
  chunk length from the *requested* window (2 MiB → 1 MiB chunks) while the
  embedded packer emitted filter tokens chunked by its *clamped* window
  (pow2 clamp, 128 KiB floor → 64 KiB tokens). The decoder un-transforms
  exactly one token region per token and its scan skips any CALL whose
  operand crosses the region end, so a boundary-crossing E8 was transformed
  by the encoder's wider window and never reverted (first divergence at
  65535: operand bytes shifted by the translation). The same mismatch let
  encoder matches cross decoder token regions, tripping the raw-source
  match validation. The pre-transform now derives its chunking from the
  packer's actual window via a single `filter_max_chunk()` helper shared
  with token emission. Regression tests: chunk-boundary encode/apply
  symmetry, boundary-crossing-CALL roundtrip, multi-token/multi-block and
  mem_src-branch roundtrip; the roundtrip fuzzer decodes with the matching
  raw-stream window (0x200000).
- **Double transform in the large-input `mem_src` branch**: pre-transformed
  data handed to a packer with `set_active_filter()` was transformed a
  second time inside `process_available()`; a `filter_pretransformed_` latch
  suppresses the in-loop transform for the `compress_buffer()` path.
- **CI cross-compiler build**: missing `<algorithm>` include and lambda
  capture fixed for the GCC/Clang legs; volume tests de-order-dependent on
  directory iteration.

### Changed

- **Window defaults aligned (embedder note)**: raw block streams carry no
  dictionary-size header, so every decompress-side default now mirrors the
  compressor's 2 MiB default — `Decompressor50::DEFAULT_WIN_SIZE` (core
  constructor default and explicit-0 fallback), dll `openrar_decompress` /
  `openrar_decompress2(0)`, wasm raw + stream-decoder fallbacks, and
  `decompress_block` in `include/openrar/openrar.hpp`. Streams decoded
  before are decoded byte-identically; streams with match distances or
  filter regions over 1 MiB now decode where they previously failed; cost
  is one extra MiB of lazily-allocated window per decoder. Consumers
  decoding non-default-window streams still pass the recorded dictionary
  size explicitly (archive/dll layers do).

### Added

- **AVX-512 match-length kernel (v1.22.0 groundwork)**: 64-byte-per-cycle
  match-length comparison in a dedicated translation unit compiled with
  `/arch:AVX512` (MSVC) / function-level target attributes (GCC, Clang) —
  512-bit intrinsics can never leak into baseline codegen. Runtime dispatch
  requires `cpu.avx512f` (CPUID + OS ZMM XSTATE, report M4 semantics) and the
  `OPENRAR_HAS_AVX512_KERNEL` compile-time capability flag. `GFNI` detection
  (leaf 7 ECX bit 8, ZMM-gated) added to `CpuFeatures` for the RS16 parity
  kernel. Cross-implementation bit-exactness gate
  (`test_match_length_bit_exactness`): every implementation the running CPU
  supports must match the scalar reference over 2300 boundary cases —
  Scalar == SSE2 == AVX2 == AVX-512 == NEON, exercised per machine.
- **GFNI RS16 fold kernel**: the Cauchy parity fold
  (`ReedSolomon16::update_ecc`) now dispatches to a `_mm512_gf2p8affine_epi64_epi8`
  kernel — each 16-bit multiply-by-constant decomposes into four 8x8 GF(2)
  byte matrices applied across 64 bytes/instruction. A one-time convention
  probe validates the instruction's matrix encoding against the scalar table
  fold and fails safe to it (worst case: no speedup, never wrong parity);
  `update_ecc_scalar` stays public as the bit-exactness reference.
  Validated in CI under **Intel SDE** (`simd-validation` job): the gate
  greps for kernel activation so an SDE/ISA mismatch fails loudly, and runs
  the interop quick gate end-to-end (real `.rev` parity through the kernel).
  `test_rs16_gfni_bit_exactness` pins dispatched == scalar over 11 block
  classes x every Cauchy coefficient.
- **Local CI-matrix preflight harness** (`tools/preflight.sh`): run the legs
  a machine can run locally; residual push-and-pray scope stays visible.
  Pre-commit runs the clang-format gate (CI parity); CI cancels superseded
  runs; the roundtrip fuzzer dumps divergence state; normative security
  architecture document added.

## [1.21.2] - 2026-09-21

Residual P2 front-load from the v1.6.0 → v1.21.0 audit (the remainder of the
P2 ledger not required for the v1.21.1 gate), plus the exit-code taxonomy
measured against the reference UnRAR oracle.

### Fixed

- **Off-grid dictionary windows (P2)**: a library caller passing an arbitrary
  `dict_size` (e.g. 4.1 GiB, which floor-quantizes to a 4 GiB header) got an
  encoder whose distance-slot table (446-slot) and match horizon were chosen
  from the REQUESTED window while the header recorded the quantized value —
  self-inconsistent archives the decoder (and WinRAR) cannot read. Window
  finalization now snaps to the exact FCI grid (base 128 KiB<<N, fraction
  steps of base/32, clamped at the maximum representable value) in both
  `prepare_add_file` and the multi-volume path, before the compressor is
  constructed. CLI `-md` values were already grid-exact. Regression test
  `test_off_grid_dict_snap_roundtrip`.
- **`:` / `:$DATA` stream names (P2, truncation vector)**: `write_alternate_stream`
  accepted archive-controlled stream names that resolve to the host file's
  DEFAULT data stream; the `CREATE_ALWAYS` open then truncated the
  just-extracted target's contents. Empty and `$DATA` (any case) stream parts
  are now rejected.
- **FHEXTRA_OWNER 255-byte name limit (P2, conformance)**: the reader clamped
  over-long name lengths and then parsed the remaining fields out of the
  middle of the name bytes (wrong ownership data flowing into `chown`); the
  writer never enforced the limit. Over-long records are now DISCARDED per
  spec on read, and the writer truncates names at 255 bytes.
- **`start_vol` orphan volume (P2)**: a failure during a new volume's header
  writes left the created file on disk (registered in the cleanup guard only
  after all writes succeeded); it is registered immediately after open.
- **`-hp` append error fidelity (P2)**: appending to a header-encrypted
  archive without a password reported `RAR_ERR_IO "cannot open existing
  archive"`; it now returns `RAR_ERR_UNSUPPORTED_FEATURE` with a precise
  message (parity with the delete surface), via `open_ex` status codes.
- **Non-throwing cleanup (P2)**: 72 bare `std::filesystem::remove(tmp_path)`
  calls on error paths (which could throw out of status-code APIs and mask
  the real failure) now use the `error_code` overload.
- **Hygiene (P3)**: removed the unreachable `//`-prefix check in
  `validate_archive_path`; the parallel pipeline no longer delivers
  completed chunks to the sink after cancellation is observed.

### Changed

- **WinRAR exit-code taxonomy (CLI)**: exit codes were measured against the
  reference CLI exit taxonomy and mapped:
  healthy=0, missing archive=10 (NO_FILES), unrecognized=13 (BADARC),
  checksum=3 (CRC), locked=4, open=6, usage=7, memory=8, no files matched=10
  for extraction/testing, wrong password=11, user break=255. Previously every
  failure collapsed to 1 — which in WinRAR semantics means "warning".
  Documented deviation: testing an encrypted archive WITHOUT a password
  returns 11 here where unrar surfaces 12 (READ); a wrong password is 11 on
  both. Enforced by interop-gate stage 15 (exit-code parity).
- **`l`/`lb`/`lt` and `t` file-mask support (P3)**: mask arguments were
  silently ignored by the list and test commands; both now filter by mask
  (`l` no-match exits 0 per the oracle; `t`/`x`/`e` no-match exits 10).
- **Switch dispatch tightening (P3)**: `rr*`/`s*`/`-ver*` prefix
  over-acceptance (typos silently became commands with default behavior)
  replaced with exact-or-validated dispatch; bare `-x@` is an error instead
  of an exclusion pattern `"@"`; `-md` values snapped down by the FCI grid
  cap print a warning.
- **ADS/ACL restore warnings (P3)**: child streams/security descriptors
  failing their CRC are reported (`W:`) instead of being dropped silently.

## [1.21.1] - 2026-09-20

Stabilization release ("Tight Base"): the blocking gate of the v1.22.0+ roadmap
(`docs/ROADMAP.md`). Closes the 16 P1 defects found by the v1.6.0 → v1.21.0
architect walkthrough audit — concentrated in error paths, commit atomicity,
the `.rev` repair scan, the parallel/WASM surface — and corrects five
inaccurate historical changelog claims (see "Corrected claims" below).

### Fixed

- **Compression — crafted-content OOB read (P1)**: `Filters50::detect_filter`
  computed `pe_off + 6 < size` in 32-bit arithmetic; a crafted `e_lfanew`
  near `UINT32_MAX` wrapped past the guard and read ~4 GiB out of bounds
  (reproduced SIGSEGV). The probe now uses 64-bit arithmetic; regression test
  `test_detect_filter_hostile_pe_offset`.
- **Compression — StreamDecoder filter-state carry (P1)**: the per-block
  decode path cleared the filter queue on every block and flushed
  `flush_all=true` at block end, so filter regions spanning RAR5 block
  boundaries aborted the stream (reproduced). Filter regions are now recorded
  in absolute file coordinates and carried across blocks of the same file;
  incomplete regions are applied when their data completes; the strict final
  flush runs only on the last block. Regression test
  `test_stream_encoder_decoder_filter_roundtrip` (m1/m3/m5).
- **Compression — StreamDecoder truncation fail-open (P1)**: `finish()`
  accepted a stream whose LastBlock-framed final block never arrived. It now
  fails closed.
- **Compression — crafted-stream filter amplification**: overlapping or
  backward filter regions are rejected at registration (disjoint, ordered
  regions only), removing the transform-amplification vector; the queue cap
  was raised 8192 → 65536 (large legitimately-filtered files emit one region
  per ~1 MiB and previously exhausted the budget).
- **Compression — >4 GiB-window OOB**: the 4-wide batched hash-insert loop
  wrote to the (empty) 32-bit tables on large-window builds; it is now
  skipped when `is_large_window_` (the 64-bit `insert_position` path handles
  those positions).
- **Compression — zero-window construction**: `StreamDecoder(0)` /
  `Decompressor50(0)` clamped after building the decompressor with
  `win_size_ == 0` (undefined window arithmetic); both now clamp in the
  constructor initialization path.
- **Mutation — commit atomicity (P1)**: `lock_archive` committed via
  `remove` → `rename`; a failed rename after a successful remove destroyed
  the archive. Single-volume commit now uses `atomic_replace`, and the
  multi-volume chain is committed in two phases (all temp files written
  first, then atomic replaces) so no volume is ever half-rewritten.
- **Mutation — checked commit-path writes (P1)**: ~20 unchecked
  `FileStream::write` / `HeaderWriter::write_*` calls on commit paths (entry
  payloads, ADS/ACL child payloads, signatures, main/end blocks) silently
  committed truncated archives on disk-full; every one is now checked and
  fails with the temp file removed.
- **Mutation — ADS/ACL orphaning on delete (P1)**: `delete_entries` /
  `delete_entries_by_index` marked only non-service entries, so a deleted
  file's trailing NTFS stream/security child records survived and extraction
  reattached them to the next surviving file. Child services now die with
  their file (`mark_trailing_child_services`); RR records are exempt and
  remain RecoveryWriter's responsibility. Regression test
  `test_delete_removes_ads_children`.
- **Mutation — volume-rewrite metadata loss (P1)**: `add_file_to_archive_vol`
  built a fresh `MainBlock` per volume, dropping `MHEXTRA_METADATA` and
  retained arc flags on rewrite; the new chain now seeds from the existing
  head volume's parsed main block.
- **Mutation — 32-bit slice truncation**: `read_packed_slice` resized through
  `size_t` from a full `uint64` length; oversized slices are now rejected,
  and `-v` sizes above `SIZE_MAX` are refused up front.
- **Recovery — foreign `.rev` adoption (P1)**: the `.rev` scan had no stem
  anchoring, so a sibling set's recovery volumes supplied the authoritative
  table and repair renamed valid volumes to `.bad` (reproduced). Candidates
  are stem-anchored (same rule as `check_has_rev_files`), a table under which
  every present volume fails CRC is refused, and `.bad` renames are the only
  destructive step. Regression test `test_rev_foreign_set_refused`.
- **Recovery — legacy `.rNN` invisibility (P1)**: the data-volume scan
  admitted only `.rar`/`.exe`, so legacy old-numbering sets were invisible to
  repair (reproduced refusal; overwrite-from-parity without `.bad`
  preservation). `.{letter}NN` extensions are now admitted and mapped.
  Regression test `test_rev_legacy_numbering`.
- **Recovery — `RevCleanupGuard` deleting pre-existing `.rev` files**: the
  failure path removed every output's `final_path`, including `.rev` files
  from an earlier successful run that this run never touched. Only outputs
  published *this run* are removed, and publication is a single atomic
  replace (no remove-then-rename window).
- **Recovery — resource bounds**: the output-stream leak on a failed
  `CreateAlways` open in `repair_rev_volumes` (left volumes locked open on
  Windows) is fixed; the `.rev` parity workspace is capped at 1 GiB with an
  honest failure instead of `bad_alloc` from absurd `-rv` requests.
- **DLL — `set_limits` TOCTOU race (P1)**: the busy flag was checked-then-
  acted; a concurrent extraction could start between the check and the
  non-atomic limit writes, racing on the limit state. Claiming is now an
  atomic CAS on both handle types, and every extract/test/list path claims
  through the same CAS (also closing same-handle callback reentrancy).
- **DLL — repair exports misreported committed mutations (P1)**:
  `openrar_archive_repair`, `openrar_archive_create_rev_volumes` and
  `openrar_archive_add_recovery_record` sampled the cancel callback *after*
  the operation and returned `RAR_ERR_ABORTED` for mutations that had already
  committed. The post-operation polls are removed (pre-op polling remains).
- **DLL — `create_file_ex` undocumented bit-smuggling**: bits 8-15 of the
  `solid` parameter were hijacked as a hidden filter-flag channel, so a
  `solid` value like `0x100` silently produced a NON-solid archive. `solid`
  now honors the documented "any non-zero value" contract; filters go
  through `create_file_opts` (`OPENRAR_FILTER_*` flags).
- **DLL — `entry_owner` OOM contract violation**: an allocation failure left
  the `HAS_USER`/`HAS_GROUP` flag set with a NULL string and returned
  `RAR_OK`; it now clears flags, frees any sibling string, and returns
  `RAR_ERR_NOMEM`. Added the missing `static_assert(sizeof(openrar_entry_owner_t) == 20)`.
- **CLI — `t` fail-open on encrypted entries (P1)**: `openrar t enc.rar`
  without a password reported OK for every entry and exited 0 while nothing
  was verified. Encrypted entries without a password now print
  `SKIPPED (encrypted - no password)` and count as errors (non-zero exit).
- **CLI — `-md` parse hardening**: the numeric tail must now be fully
  consumed (`-md16mxyz` is an error), non-finite values are rejected before
  the double→uint64 cast (latent UB on `-md1e19` / `-mdinf`), and the range
  check runs pre-cast.
- **CLI — `x`/`e` argument UB**: `last.back()` on an empty string argument
  (`openrar x arc ""`) is guarded.
- **CLI — Windows case-insensitive extraction race**: the duplicate-target
  guard compared paths case-sensitively, so `ReadMe.txt` and `readme.txt`
  extracted as two parallel jobs writing one physical file; target identity
  is case-folded on Windows.
- **CLI — `p` stdout mode leak**: the binary translation mode set for raw
  `p` output is now restored on every exit path.
- **CLI — honest repair/rv diagnostics**: `rv` failures reported "non-volume
  archive" for IO/parity errors and `r` failures lumped `.rev`-set mismatches
  into one message; both now state the actual failure classes.
- **WASM — `createArchive` hooks double-free (P1)**: the hooks pointer was
  freed in `unwireHooks` *and* again in the `finally` block, double-freeing
  into the shared dlmalloc heap on every hooks-using call. Regression test
  added (`createArchive ... hooks conformance`).
- **WASM — progress callback signature trap (P1)**: the callback was
  registered as `'vijj'` while the C ABI is `(i64 done, i64 total, i32 user)`
  = `'vjji'`, trapping the module on the first C-ABI progress callback.
- **Format — `MHEXTRA_METADATA` name-length overflow**: an addition-form
  guard (`cur + name_len <= rec_end`) wrapped on crafted near-2^64 vint
  lengths and issued an unbounded `std::string::assign` (length_error
  natively, wasm-aborting); replaced with the subtraction form used by the
  filename path.
- **Hygiene**: SFX conversion uses the hardened unpredictable temp path with
  `CreateNew` (the old steady-clock name was predictable and pre-plantable);
  `copy_stream_region` checks its seek; dead `ArchiveMutator::plan_batch` and
  the ambiguous `move_file_to_archive_vol` overload were removed; a short
  SFX-stub read no longer silently zero-fills; the append-path QO locator is
  guarded under header encryption (matching the fresh-create path).

### Changed

- **Architect review workflows relocated out of the repository**: the `architect-challenge` and
  `architect-walkthrough` review workflows (bundled into the repo in 1.8.0) now live at
  the user configuration level where they apply across all workspaces. Historical releases retain their copies.
- **Parallel filter parity**: the chunk-parallel pipeline cannot honor
  pre-processing transforms (chunk-relative offsets would corrupt the
  position-dependent E8/E8E9/ARM transforms, and regions must not cross chunk
  boundaries). Content is now probed with the same leading-sample
  `detect_filter` call the sequential path uses: if a filter would trigger,
  the file takes the sequential path and the request is honored; otherwise it
  compresses chunk-parallel filter-free — which is what the sequential path
  would produce. `-mt1` and `-mt>1` now always take the same path for the
  same input (byte-identical output for filter-triggering content; regression
  test `test_parallel_filter_parity`).

### Corrected claims (historical entries)

- [1.21.0]: header windows record the full (adaptively clamped) dictionary,
  NOT `min(dict, chunk_size)` — the claimed reduced-RAM recording was never
  implemented (it requires grid-snapping the encoder window to the FCI
  quantization first; see the code comment at the recording site). The
  `-mt` switch itself clamps to 64; the 16-worker clamp applies to the
  single-file chunk pipeline only.
- [1.20.0]: the described "per-chunk parity zeroing" defects were not
  observable in shipped v1.19.0 (rs16 already zeroes on the first fold);
  the memsets added in v1.20.0 are defense-in-depth, not a repair.
- [1.19.0]/[1.14.0]: the multi-volume slicing stage buffers one volume slice
  (O(vol_size)), not O(dictionary window); the minimum volume-size guard is
  `vol_size < 1024` → reject, not `>= 4096`.
- [1.9.3]: strict UTF-8 filename rejection maps to `RAR_ERR_TRUNCATED`
  (`-3`); the claimed `RAR_ERR_BAD_DATA` code does not exist.

## [1.21.0] - 2026-09-20

### Added

- **High-Throughput Multi-Threaded Compression (`-mt`) & Block Pipeline**:
  - **Format-Legal Chunk-Parallel RAR5 Compression**:
    - Leverages RAR5's self-contained block bitstream framing (per-block Huffman tables and explicit `LastBlock` flags) to divide single large files into independent 2–4 MiB chunks compressed across multiple CPU cores.
    - Guarantees 100% compatibility with official `UnRAR.exe` 7.20 and native `Decompressor50` without any format extensions or unpacker modifications.
  - **Exclusive Concurrency Dimension Architecture**:
    - Eliminates nested thread-pool deadlock hazards by strictly enforcing the single-dimension concurrency rule: multi-file batches parallelize across files with single-threaded compression per file (`file_threads = 1`), while single files parallelize across chunks (`chunk_threads = mt_threads`).
    - Resolves bare `-mt` to `core::hardware_thread_hint()`, with `-mt1` forcing single-threaded mode. (Corrected in 1.21.1: the switch-level clamp is 64; the 16-worker clamp applies to the single-file chunk pipeline only.)
  - **Bounded-Memory Streaming Block Pipeline (`ParallelBlockPipeline`)**:
    - Implements streaming pipeline for files $> 16\text{ MiB}$ with in-order chunk emission and bounded in-flight memory throttled to $2 \times \text{threads}$.
    - Memory footprint is strictly bounded by clamping worker dictionary windows to chunk size ($\le 16\text{ MiB}$ per worker), with instant vector deallocation after block emission.
    - Enforces match-finder clamping at chunk boundaries (`src_loaded_ = chunk_len`) and disables filters in chunked mode (`FilterMode::DisableAll`) to prevent cross-boundary corruptions.
    - Sentinel repeat match initialization (`old_dist_ = -1`) mathematically prevents cross-chunk distance state contamination.
    - Header windows record the full (adaptively clamped) dictionary. (Corrected in 1.21.1: the claimed `win_size = min(dict, chunk_size)` recording was never implemented; see also the claim ledger in the 1.21.1 entry.)
  - **Additive C DLL ABI Parallel Interfaces**:
    - Added `#define OPENRAR_ABI_FEATURE_PARALLEL_COMPRESS (1ull << 15)` in `openrar_dll.h`.
    - Exported `openrar_archive_create_file_opts_mt` supporting caller-specified thread counts, with legacy `openrar_archive_create_file_opts` delegating to it with `threads = 1`.
    - Maintained frozen `OPENRAR_DLL_API_VERSION = 1` ABI contract and entry struct layouts.
  - **Comprehensive Verification & Canonical Interop Gate**:
    - Added unit test suite `tests/unit/parallel_compress_tests.cpp` covering 16 KiB framing spike, determinism, roundtrip methods 1..5, streaming pipeline, mid-stream cancellation, and small file bypass.
    - Added Node.js test suite `tools/tests/parallel_compression.tests.mjs` verifying multi-threaded chunk compression, < 3% ratio delta vs `-mt1`, multi-file batch exclusive concurrency, and bare `-mt`.
    - Added Stage 14 to canonical `tools/interop_gate.py`, verifying 100% pass rate against official reference `UnRAR.exe` 7.20 across all 14 stages.

## [1.20.0] - 2026-09-20

### Added

- **Standalone Recovery Volumes (`.rev` / `-rv`) Generation & Engine Parity**:
  - Multi-Chunk Reed-Solomon Parity Accumulation Integrity:
    - Added per-chunk parity zeroing to `RecoveryWriter::write_rev_volumes` for multi-chunk volume sets (>1 MiB per volume). (Corrected in 1.21.1: the described residual contamination was not observable in shipped 1.19.0; the zeroing is defense-in-depth.)
    - Added per-chunk reconstruction zeroing to `RecoveryWriter::repair_rev_volumes` during Cauchy Reed-Solomon decode passes (defense-in-depth; see 1.21.1 corrections).
    - Guarantees byte-for-byte exact parity encoding and reconstruction for multi-volume archives of arbitrary size.
  - Missing-Volume Direct Repair Entry Parity:
    - Prioritized `has_rev_files` check ahead of volume existence in `RecoveryWriter::repair`, permitting recovery volume reconstruction when passed missing volume paths (e.g. `openrar r archive.part02.rar`).
  - Standalone `rv` Command Path Normalization:
    - Extended `vol_name_to_first_name` to probe existing disk files across candidate digit widths (`.part1.rar`, `.part01.rar`, `.part001.rar`), restoring full WinRAR CLI parity when passing archive base names (`openrar rv1 archive.rar`).
  - Additive C DLL ABI Recovery Interfaces:
    - Added `#define OPENRAR_ABI_FEATURE_REC_VOL (1ull << 14)` in `openrar_dll.h`.
    - Added `openrar_archive_create_rev_volumes` and `openrar_archive_add_recovery_record` DLL exports.
    - Updated `openrar_archive_repair` to support reconstructing missing archive volumes via `.rev` files without failing existence prechecks.
    - Preserved frozen `OPENRAR_DLL_API_VERSION = 1` ABI contract and entry struct layouts.
  - Comprehensive Verification & Dual-Oracle Interop:
    - Authored `tools/tests/recovery_volumes.tests.mjs` verifying multi-chunk volume repair, direct missing volume repair, CLI base name normalization, and dual-oracle cross-validation against official WinRAR / UnRAR 7.20.

## [1.19.0] - 2026-09-20

### Added

- **Multi-Volume Header Encryption (`-hp` with `-v`) & Metadata Parity (`-z`, `-k`)**:
  - Multi-Volume Header Encryption (`-hp` combined with `-v`):
    - Emits plaintext RAR5 signature immediately followed by a canonical `HEAD_CRYPT` block on every volume in a multi-volume chain.
    - Shares identical `CryptBlock` (salt, IV, iteration count, password check) derived via PBKDF2 across all volumes.
    - Encrypts all subsequent block structures (MainBlock, CMT service blocks, FileBlocks, EndArcBlock) via AES-256-CBC, each preceded by its own 16-byte random IV.
    - Preserves 16-byte alignment on intermediate volume slice boundaries (`slice = (slice / 16) * 16`), ensuring clean decryption without fractional block carryover across volume extents.
  - Archive Comment (`-z`) on Multi-Volume Sets:
    - Writes `CMT` service block right after `MainBlock` on the head volume (`vol_idx == 0`).
    - Respects header encryption when `-hp` is active, re-encrypting the comment block.
    - `openrar lt` technical listing reads and displays the archive comment.
  - Archive Lock (`-k` and command `k`) on Multi-Volume Sets:
    - Automatically marks `MHFL_LOCK` (`0x0004`) in `MainBlock.arc_flags` across all volumes.
    - Stream-based multi-volume mutation in `ArchiveMutator::lock_archive`: opens each volume individually, updates `MainBlock`, and preserves all file extents, service records, and EndArc blocks verbatim.
    - Protects against subsequent file addition or mutation across both single and multi-volume archives.
  - Additive DLL ABI Integration:
    - Added `#define OPENRAR_ABI_FEATURE_VOL_ENCRYPT (1ull << 13)` in `openrar_dll.h`.
    - Exposed feature flag in `openrar_abi_features()`.
  - Comprehensive Test Suite & Dual-Oracle Cross-Validation:
    - Authored `tools/tests/volume_encryption.tests.mjs` verifying multi-volume header encryption, comments, locking, and combinations against official WinRAR / UnRAR 7.20.

## [1.18.0] - 2026-09-20

### Added

- **RAR 7.0 Fractional & Non-Power-of-Two Dictionary Sizing (bits 15–19 $F$, `FCI_RAR5_COMPAT`)**:
  - Full implementation of RAR 7.0 non-power-of-two dictionary sizing and fractional 1/32 dictionary steps:
    - Encodes discrete window coordinates $D = \text{base} + (\text{base} / 32) \times F$ into bits 10–14 (base $N$) and bits 15–19 (fraction $F$).
    - Supports canonical compression info flags: `FCI_ALGO_MASK` (`0x003F`), `FCI_SOLID` (`0x0040`), `FCI_METHOD_MASK` (`0x0380`), `FCI_DICT_MASK` (`0x7C00`), `FCI_DICT_FRACT_MASK` (`0xF8000`), and `FCI_RAR5_COMPAT` (`0x100000`).
    - Sets `FCI_RAR5_COMPAT` (`0x100000`) for all RAR 7 dictionary-sized archives to guarantee official WinRAR and UnRAR 7.20+ cleanly decouple extended dictionary sizing from the decompression stream algorithm, reporting `RAR 5.0(v50)` and unpacking with zero checksum errors.
  - CLI switch enhancement:
    - `-md` now supports non-power-of-two values (e.g. `-md24m`, `-md48m`), fractional/decimal inputs (e.g. `-md1.5g`), and unit-less numeric arguments defaulting to MB.
    - Technical listing (`openrar lt`) now displays formatted dictionary size for each archive entry.
  - Additive DLL ABI Integration:
    - Added `#define OPENRAR_ABI_FEATURE_DICT_EX (1ull << 12)` in `openrar_dll.h`.
    - Exposed feature flag in `openrar_abi_features()`.
  - Comprehensive Test Suite & Dual-Oracle Cross-Validation:
    - Authored `tools/tests/dict_sizing.tests.mjs` verifying creation, self-test, roundtrip extraction, and dual-oracle cross-validation against official WinRAR/UnRAR 7.20.

## [1.17.0] - 2026-09-20

### Added

- **POSIX User & Group Ownership (`FHEXTRA_OWNER` `0x06`, `-ow`, `-og`)**:
  - Implemented complete format serialization and deserialization for RAR5 owner extra record `0x06` (`FHEXTRA_OWNER`).
  - Flag handling: `0x01` (user name string), `0x02` (group name string), `0x04` (numeric UID), `0x08` (numeric GID).
  - CLI switch support:
    - `-og` / `-og<group>`: Store group name or numeric GID in archive extra records.
    - `--group=<group>` / `--owner=<user>`: Store symbolic user/group names or numeric UID/GID overrides.
    - Technical listing (`lt`): Displays user name, group name, UID, and GID attributes when present.
    - Extraction: Restores POSIX ownership attributes on Unix/POSIX targets when run as root (`euid == 0`) or when `-ow` / `-og` is requested.
  - Additive DLL ABI Integration:
    - Added `#define OPENRAR_ABI_FEATURE_OWNER (1ull << 11)` in `openrar_dll.h`.
    - Added `#define OPENRAR_ENTRY_FLAG_HAS_OWNER (1u << 10)` in `openrar_dll.h`.
    - Defined 20-byte packed struct `openrar_entry_owner_t` allowing zero-allocation numeric UID/GID queries.
    - Exported `openrar_archive_handle_entry_owner` and `openrar_archive_entry_owner_free`.
  - Comprehensive Test Suite & Dual-Oracle Cross-Validation:
    - Authored `tools/tests/owner.tests.mjs` verifying symbolic group, numeric GID, combined user/group overrides, technical listing, and dual-oracle cross-validation against official WinRAR 7.20.

## [1.16.0] - 2026-09-19

### Added

- **RAR5 File Versioning (`-ver[n]`) & Historical Version Pipeline**:
  - Implemented RAR5 file versioning support according to format specification and WinRAR parity.
  - Extra record `0x04` (`FHEXTRA_VERSION`) handling:
    - Encodes 64-bit VINT flags (`0x00` default) and 64-bit VINT version number.
    - Historical versions carry `has_file_version = true` and `file_version = 1, 2, ...`.
    - Active unversioned entries represent the latest active revision without `FHEXTRA_VERSION`.
  - Zero-recompression mutating pipeline in `ArchiveMutator::write_batch_add` & `write_batch_add_ex`:
    - Converting active entries into historical versions promotes existing entries without recompression or re-encoding.
    - Zero-overhead payload byte copying via `copy_stream_region` directly from existing offsets, preserving bit-exact payload CRC32 and memory efficiency.
    - Pruning enforcement with `-vern`: limits total historical versions to $n$, pruning oldest historical versions while preserving solid chain invariants.
- **CLI `-ver[n]` Switch & Extraction Semantics**:
  - Added `-ver` argument parsing precedence strictly evaluated before `-v` to prevent volume switch collisions.
  - Archive listing (`l`, `lt`) appends `;version` to historical versions and outputs `File version: <v>` in technical listings.
  - Extraction semantics:
    - Default extraction (`x` / `e`): extracts only latest active versions, skipping historical versions unless explicitly targeted by name with `;`.
    - `-ver`: extracts all versions with `;version` suffixes appended to avoid file collisions on disk.
    - `-verN`: extracts specifically version $N$ without suffix.
- **Additive DLL ABI Flag (`OPENRAR_ENTRY_FLAG_HAS_VERSION`)**:
  - Added `OPENRAR_ENTRY_FLAG_HAS_VERSION = (1u << 9)` in `include/openrar/openrar_dll.h`.
  - Populated in `FileArchiveHandle::entry_ex` while preserving frozen 64-byte `openrar_archive_entry_t` struct layout.
- **Comprehensive Test Suite & Dual-Oracle Cross-Validation**:
  - Authored `tools/tests/versioning.tests.mjs` verifying version accumulation, `-vern` pruning, default extraction, `-ver` multi-extraction, and targeted version extraction.
  - Verified bidirectional compatibility against official WinRAR 7.20 (`rar.exe` and `UnRAR.exe`).

## [1.15.0] - 2026-09-19

### Added

- **Pre-Processing Filter Pipeline & Compression Ratio Parity**:
  - Implemented full forward filter transform pipeline in `Filters50` (`encode_e8`, `encode_arm`, `encode_delta`) matching RAR5 specification and WinRAR 7.20 bitstream rules.
  - Added x86 CALL/JMP (`E8`, `E8E9`) jump address translation with circular dictionary wrap-around and relative offset calculation.
  - Added ARM BL relative instruction translation with PC-relative branch decoding.
  - Added multi-byte / multi-channel delta transform (`Delta`) with automatic channel detection (1..32 channels) and stride-based difference filtering for raw audio, imagery, and columnar binary data.
  - Integrated in-band filter token emission in `Compressor50` (`FilterToken`, slot 256 execution records, block length vint encoding) with bounded sliding window invariants.
- **First-Class `-mc` Switch Engine in CLI**:
  - Added full support for the WinRAR `-mc` switch family:
    - `-mc-`: Disable all pre-processing filters.
    - `-mc[param]E[+|-]`: Configure / force / disable x86 executable filter (`E8`/`E8E9`).
    - `-mc[param]A[+|-]`: Configure / force / disable ARM branch filter.
    - `-mc[param]D[+|-]`: Configure / force / disable multi-channel delta filter with channel stride override (e.g. `-mc16:4D+`).
    - `-mc[param]L[+|-]` & `-mc[param]X[+|-]`: Tolerant acceptance for long-range and exhaustive matching switches.
    - Compound multi-filter switch syntax support (e.g. `-mcE+D-`).
- **Additive DLL API Filter Negotiation (`OPENRAR_ABI_FEATURE_FILTERS`)**:
  - Exported `openrar_archive_create_file_opts` under new additive feature bit `OPENRAR_ABI_FEATURE_FILTERS = (1ull << 10)` in `include/openrar/openrar_dll.h`.
  - Added bitmask flags `OPENRAR_FILTER_DISABLE_ALL`, `OPENRAR_FILTER_FORCE_E8`, `OPENRAR_FILTER_DISABLE_E8`, `OPENRAR_FILTER_FORCE_ARM`, `OPENRAR_FILTER_DISABLE_ARM`, `OPENRAR_FILTER_FORCE_DELTA`, and `OPENRAR_FILTER_DISABLE_DELTA`.
  - Preserved strict backward ABI stability (`OPENRAR_DLL_API_VERSION = 1`, 64-byte `openrar_archive_entry_t` unchanged).
- **Solid Archive & `StreamEncoder` Filter Invariants**:
  - Enforced per-file filter isolation in solid archives: filter token bounds and transforms strictly reset at entry boundaries while preserving continuous LZ sliding dictionary history across solid chains.
  - Integrated in-place filter transformations into `StreamEncoder` and `Compressor50` bounded memory windows, producing bit-identical compressed streams with zero unbounded RAM growth.
  - Added WASM / C API streaming encoder export `openrar_stream_create_ex(method, win_size, filter_flags)` and updated npm package (`wasm/js/openrar.js`, `openrar.d.ts`) with `filterMode: 'auto' | 'none' | 'e8' | 'arm' | 'delta'` in `compressStream` and `compressStreamChunks`.
- **Dual-Oracle Cross-Validation**:
  - Expanded dual-oracle interop gate (Track 2) with full bidirectional filter test matrix against official WinRAR 7.20 (`rar.exe`) and UnRAR 7.20 (`UnRAR.exe`).

## [1.14.0] - 2026-09-19

### Added

- **First-Class Native Archive Creation in C ABI / DLL (`OPENRAR_ABI_FEATURE_CREATE`)**:
  - Exported `openrar_archive_create_file` and `openrar_archive_create_file_ex` under additive feature bit `OPENRAR_ABI_FEATURE_CREATE = (1ull << 9)` (`docs/versioning.md`), preserving the frozen 64-byte `openrar_archive_entry_t` ABI contract.
  - Supports non-existent target bootstrapping, atomic durability replacement, exact dictionary window sizes (`dict_size`), password encryption, solid chaining, and real-time progress/cancellation callbacks.
  - Added RAII C++ convenience wrapper `openrar::Archive::create`.
  - Relaxed `openrar_archive_add_files_file` to accept compression methods 0–5, modern dictionary sizes up to 64 GiB, and automatic creation for non-existent archive targets.
- **Streaming Multi-Volume Creation (`-v<size>`) Without Whole-File RAM Buffering**:
  - Overhauled `ArchiveMutator::add_file_to_archive_vol` to guarantee an invariant $O(\text{dictionary window})$ memory ceiling during multi-volume creation, completely eliminating `uncompressed.resize(file_sz)` whole-file RAM buffering.
  - Stream-compresses large files through bounded spool buffers and slices payloads across volume boundaries using 64-bit extents and offsets.
  - Connected the `-md` custom dictionary switch to multi-volume archiving and preserved transactional `.mv_bak` sidecar replacement. (Corrected in 1.21.1: the minimum volume-size guard is `vol_size < 1024` -> reject, not `>= 4096`.)
- **Direct-to-Archive Streaming Compression (Zero Double-Spooling via Fixed-Width vint Back-Patching)**:
  - Eliminated temporary disk spool files (`spool_tmp`) for large unencrypted files during single-file and sequential additions, cutting disk write I/O by 50% and peak scratch disk usage to 1x payload.
  - Implemented 10-byte fixed-width vint (`push_vint_fixed`) header back-patching in `HeaderWriter::serialize_file_block`, allowing in-place updating of `pack_size`, `data_crc32`, and header CRC without shifting byte offsets or violating RAR5 specification leniency.
  - Integrated deterministic store fallback truncation (`out.truncate(orig_pos)`) for payloads that expand during compression.
- **`StreamEncoder` Store-Mode RAM Uncapping & Bidirectional WASM Streaming**:
  - Uncapped store mode (`method == 0`) streaming in `StreamEncoder`, passing chunks directly to `flush_cb_` or yielding via `take_output` with zero whole-stream RAM buffering.
  - Added incremental block pulling (`take_output`) to `StreamEncoder`.
  - Exported streaming compressor C ABI functions (`openrar_stream_compress_new`, `openrar_stream_compress_feed`, `openrar_stream_compress_pull`, `openrar_stream_compress_finish`, `openrar_stream_compress_free`).
  - Added `compressStreamChunks` async generator to the WebAssembly npm wrapper, achieving full bidirectional streaming symmetry (`compressStream`, `compressStreamChunks`, `decompressStream`, `decompressStreamChunks`).
  - Bounded WASM compression dictionary allocations to $\le 64\text{ MiB}$ under `__EMSCRIPTEN__` to prevent 32-bit linear memory exhaustion.

## [1.13.0] - 2026-09-19

### Added

- **64-Bit In-Memory Extraction Buffers**:
  - Raised `MAX_STREAM_OUTPUT` (`Decompressor50`) and `MAX_TOTAL_OUTPUT` (`BufferArchive`) from 4 GiB to **64 GiB** on 64-bit native platforms (`sizeof(void*) >= 8`), guarded with `std::bad_alloc` exception handling mapping to `AllocationFailed` / `RAR_ERR_NOMEM`.
  - Preserved defensive 2 GiB bounds on 32-bit / Emscripten WASM builds.
- **64-Bit Recovery Parity Buffer Scaling**:
  - Raised `MAX_PARITY_BUFFER_CAP` in `RecoveryRecord` from 2 GiB to **64 GiB** on 64-bit platforms, enabling multi-gigabyte RS-parity blocks for large archives while preserving 2 GiB bounds on 32-bit platforms.
- **64-Bit Compression Match Finder Horizon**:
  - Implemented 64-bit match-finder tables (`head64_` / `prev64_`) in `Compressor50` when `win_size_ > 4 GiB`, eliminating 32-bit distance truncation in sliding-window match searches across $> 4\text{ GiB}$ horizons.
  - Dynamically allocates 64-bit tables only for $> 4\text{ GiB}$ dictionaries, maintaining zero overhead and 32-bit cache locality for standard dictionaries ($\le 4\text{ GiB}$).
- **Dynamic CLI Concurrency RAM Budget**:
  - Scaled CLI concurrency `PREPARE_BUDGET` dynamically based on detected host physical RAM (`GlobalMemoryStatusEx` on Windows, `sysconf` on POSIX), allocating 25% of system RAM clamped between 1 GiB and 32 GiB.
  - Concurrency throttling for large dictionaries now dynamically adjusts worker threads against available physical memory.

## [1.12.0] - 2026-09-19

### Added

- **Elimination of Arbitrary Memory & Window Ceilings**:
  - Uncapped `ALLOC_LIMIT` in `Decompressor50` and `format::headers` to **64 GiB** on 64-bit native hosts (`sizeof(void*) >= 8`), matching WinRAR 7.0 max profile, while preserving defensive 1 GiB / 2 GiB bounds on 32-bit / Emscripten WASM.
  - Raised `MAX_WIN_SIZE` in ABI contract (`src/api/abi_contract.hpp`) and C DLL (`src/dll/dll_api.cpp`) to 64 GiB on 64-bit native platforms.
  - Implemented lazy window allocation in `Decompressor50` with `try/catch(const std::bad_alloc&)` mapping allocation exhaustion to `DecompressErrorCode::AllocationFailed`.
- **64-Bit Distance Bit Decoding**:
  - Implemented `core::uint64 BitReader::get_bits64(unsigned int count)` leveraging the 64-bit accumulator register (`acc_`).
  - Fixed 32-bit distance truncation bug in `Decompressor50::decompress_internal`: extra-distance slots 68–79 (`d_bits > 36`, distances $> 4\text{ GiB}$) now decode via `get_bits64(d_bits - 4)` into `core::uint64 extra` without truncation or assertion failures.
- **Exact Byte Dictionary Parameterization**:
  - Modernized `ArchiveMutator::prepare_add_file` to accept `core::uint64 dict_size` directly instead of a lossy `window_log2`.
  - Maintained backward compatibility: inputs 1..15 decode to `0x20000ULL << (val - 1)`, while values > 15 are treated directly as byte counts.
  - Removed 15-iteration cap loop in CLI `main.cpp`, passing `opt_dict_size` directly to preserve fractional non-power-of-two dictionaries (`-mdx48m`, `-mdx96m`) and large dictionaries (`-md4g`..`-md64g`).
- **Archive Reader Error Fidelity**:
  - `ArchiveReader` and `BufferArchive` explicitly map decompressor `AllocationFailed` to `RAR_ERR_NOMEM (-5)` instead of falling through to misleading `RAR_ERR_TRUNCATED (-3)`.
  - Oversized dictionaries cleanly map to `RAR_ERR_LIMIT_EXCEEDED (-15)`.

## [1.11.0] - 2026-09-19

### Added

- **Incremental Streaming Decompressor (`StreamDecoder`) & WASM API**:
  - Bounded memory decoder architecture decoupling bit-reading from stream chunk boundaries via stateful input FIFO staging (`in_queue_`).
  - Native WebAssembly C ABI exports (`openrar_stream_decompress_*`) and async TypeScript generators (`decompressStream`, `decompressStreamChunks`).
  - Enforced defensive 64 MiB window allocation ceiling under `__EMSCRIPTEN__` to prevent linear memory exhaustion.
- **RAR7 Format Level Emission (`unp_ver = 1`) & Fractional Dictionaries**:
  - Exact formula serialization for RAR7 dictionary fractions `(win_size - pow2) * 32 / pow2` with 31 ceiling clamp in `HeaderWriter`.
  - Decoupled `unp_ver` from distance slot table sizing: `TABLE_SIZEX = 446` reserved strictly for $> 4\text{ GiB}$ dictionaries, retaining `TABLE_SIZE = 430` for intermediate non-power-of-two dictionaries $\le 4\text{ GiB}$.
- **Multi-Volume `.rev` Cauchy Parity Repair in C DLL ABI**:
  - Added `openrar_archive_repair` and ABI feature bit `OPENRAR_ABI_FEATURE_REPAIR = (1ull << 8)` supporting inline Recovery Records and external Cauchy Reed-Solomon `.rev` parity reconstruction.
- **Vectorized SIMD Match Acceleration**:
  - Boundary-guarded AVX2, SSE2, and ARM Neon match-finding loops in `src/compress/arch/match_simd.hpp`.

## [1.10.0] - 2026-09-18

### Added

- **Engine Streaming & Unbounded File Size**:
  - Removed internal 1 GiB file size cap via 16 MiB spooling threshold (`SPOOL_MEMORY_THRESHOLD = 16 MiB`) enabling multi-gigabyte file mutations without unbounded memory consumption.
  - RAII `SpoolFileGuard` ensuring guaranteed temporary file unlinking and zero temp leakage across exceptions, cancelation, and write aborts.
  - In-flight AES-256-CBC encryption to spool when archive encryption is enabled, ensuring zero unencrypted plaintext touches disk.
  - Large uncompressed files (> 16 MiB) stream directly from source path into archive writes without allocating intermediate disk spool files.
  - Single-pass store streaming with in-flight CRC calculation and header back-patching, accelerating uncompressed `-m0` throughput from 74.7 MB/s to 373.9 MB/s (5x speedup, outperforming WinRAR 7.20 by 25.3%).
  - Upgraded transfer and streaming buffers to 1 MiB across `copy_stream_region` and payload ingestion loops.
- **Adaptive Dictionary Window Sizing & CLI `-md<size>` Switch**:
  - Scaled default compression dictionaries: `-m3` to 8 MiB (was 2 MiB), `-m4` to 16 MiB (was 4 MiB), `-m5` to 64 MiB (was 16 MiB).
  - Adaptive dictionary clamping for non-solid files: clamps window size down to the nearest power of two of file size (floor 128 KiB) to avoid allocating oversized dictionaries for small files.
  - CLI `-md<size>` (e.g. `-md16m`, `-md64m`) supporting 128 KiB to 1 TiB dictionary sizes with dynamic thread concurrency throttling under `PREPARE_BUDGET` (1 GiB).
  - Accurately gated compressor workspace memory estimation ($5W + 6\text{ MB}$) in `compress_plan.hpp`.
- **True Cross-File Solid Compression Safety**:
  - Enforced single-worker constraint (`threads = 1`) for solid batch compression in `run_batch_add`, eliminating cross-file dictionary race conditions.
- **CLI Ergonomics & Parity**:
  - `p` command: stream archive entries directly to stdout in raw binary mode (`_O_BINARY` on Windows) via `ArchiveReader::extract_entry_sink`.
  - Positional `@<list>` listfile argument expansion with UTF-8 BOM removal and `#`, `;`, `//` comment stripping.
  - `-x<pattern>` and `-x@<list>` file exclusion filtering supported across all CLI commands (`a`, `u`, `f`, `m`, `x`, `e`, `l`, `t`).
- **C DLL ABI Additions**:
  - `openrar_archive_handle_set_limits`: dynamic runtime extraction limits on open archive handles with `std::atomic<bool> busy` concurrency protection returning `RAR_ERR_BUSY = -14` during active extractions.
  - ABI feature discovery bit `OPENRAR_ABI_FEATURE_SET_LIMITS = (1ull << 7)`.
  - Static assertion parity between C DLL ABI and core engine `RAR_ERR_BUSY`.

## [1.9.3] - 2026-09-18

### Added

- **Resource Limits API (`ExtractionLimits`, `LimitState`, `RAR_ERR_LIMIT_EXCEEDED = -15`)**:
  - Fine-grained resource limit enforcement in extraction pipeline: `max_member_bytes`, `max_total_bytes`, and `max_header_bytes`.
  - In-flight dynamic budget tracking across streaming decompression chunks (`kStreamChunk = 64 KiB`) providing deterministic aborts against decompression bombs even with `FHFL_UNPUNKNOWN`.
  - Cumulative header and decompression limits across multi-volume sets.
  - Mirrored in C DLL ABI with `RAR_ERR_LIMIT_EXCEEDED = -15` (with static assertions in `abi_contract.hpp`) and TypeScript definitions in `wasm/js/openrar-archive.d.ts`.
- **Formal Extraction Contract (`docs/EXTRACTION_CONTRACT.md`)**:
  - Architectural contract specifying cancellation granularity, CRC/BLAKE2sp checksum verification ordering, solid archive replay semantics, memory and byte budget limits, and multi-volume boundaries.
- **RFC 3629 UTF-8 Filename Validation Hardening**:
  - Implemented strict RFC 3629 UTF-8 validator in `core::is_valid_utf8` rejecting non-shortest forms, surrogate code points (`U+D800`..`U+DFFF`), and out-of-range values.
  - Enforced in `HeaderReader` for RAR5 file header filenames, rejecting corrupted or malicious archives. (Corrected in 1.21.1: the failure maps to `RAR_ERR_TRUNCATED` (-3); no `RAR_ERR_BAD_DATA` code exists.)
- **Golden Fixture Harness & Deterministic Tooling**:
  - Cross-platform golden fixture suite with portable `=key=value` naming scheme to avoid Windows NTFS alternate data stream collisions (`tests/fixtures/README.md`).
  - Automated generator (`tools/generate_golden.ps1`) and hash verifier (`tools/check_golden.ps1`) validating writer and mutator archives against companion `.sha256` files.
  - CTest test harness integration in `tests/unit/golden_fixtures_tests.cpp`.
- **Writer Plan/Schedule/Execute Separation (`src/compress/compress_plan.hpp`)**:
  - Refactored `ArchiveMutator` and archive writing architecture cleanly separating pre-execution planning (`CompressPlan`, `ExecutionPlan`, `EntryPlan`), concurrency/resource scheduling, and low-level byte serialization.

## [1.9.2] - 2026-09-18

### Added

- **7 Automated Interop Boundary Quality Gates (`tools/interop_gate.py`)**:
  - Track 1: Solid mixed-stream invariants (`-s -m3` mixing 0B files, store fallbacks, and compressed files without dictionary corruption).
  - Track 2: RAR5 executable filter decoding (`-mc`) across 512K/1M circular ring-buffer boundaries.
  - Track 3: High-precision 64-bit Windows FILETIME timestamps with pre-1970 negative Unix epoch and post-2038 rollover protection.
  - Track 4: Multi-byte UTF-8 password and key derivation (`-p` / `-hp`) across German umlauts, French accents, CJK characters, and 4-byte UTF-8 emojis.
  - Track 5: QuickOpen (QO) table invalidation and locator stripping upon external mutation (`openrar d`, `u`, `f`, `k`).
  - Track 6: Recovery volume (`.rev`) Cauchy erasure coding $GF(2^{16})$ parity compatibility with official WinRAR repair (`rar rc`).
  - Track 7: 64-bit VINT size bounds and in-memory heap allocation exhaustion guards.
- **Local UnRAR Integration (`dev\unrar`)**:
  - Automatically discovers and prefers local `UnRAR.exe` builds alongside official WinRAR installations for zero-setup local conformance verification.

### Fixed

- **RAR5 Executable Filter Transform & Deserialization**:
  - Fixed bitstream deserialization in `Decompressor50`: filter length and offset parameters now decode via official 2-bit length prefix + LE32 (`read_filter_data`), eliminating bitstream desynchronization previously caused by LEB128 parsing.
  - Modified `flush_pending_blocks` to transform filtered data out-of-place directly into the output callback rather than writing back to `window_`, guaranteeing that subsequent LZ77 string matches reference raw un-transformed dictionary history.
- **Pre-1970 Negative Timestamp Arithmetic Underflow**:
  - Fixed Windows `FILETIME` conversion in `ArchiveMutator` to store native 64-bit FILETIME values directly (`fa.ftLastWriteTime`) with `is_unix = false` and spec-compliant extra flags (`0x02` mtime, `0x04` ctime, `0x08` atime), preventing year 1965 from wrapping to year 2101 in WinRAR.
- **Windows CLI Argument Unicode Encoding**:
  - Replaced ANSI `char* argv[]` argument ingestion on Windows with `CommandLineToArgvW(GetCommandLineW())` converted to UTF-8 in `main.cpp` and `sfx_main.cpp`, guaranteeing that non-ASCII CLI passwords match WinRAR UTF-8 key derivation.

## [1.9.0] - 2026-09-18

### Added

- **`MHEXTRA_METADATA` Serialization & Mutation Preservation (`-ams` / `-am`)**:
  - Full deserialization in `HeaderReader::parse_main_block` and serialization in
    `HeaderWriter::write_main_block` for RAR5 main header extra record `0x02`.
  - Encodes archive software identity, nanosecond-precision ctime, and Unix epoch flags.
  - Complete mutation inheritance in `ArchiveMutator`: archive mutations (`d`, `u`,
    `f`, `m`, `k`, `s`, `-rr`) preserve `MHEXTRA_METADATA` from the original archive
    unless explicitly overridden.
  - Conformance test enabled in `tools/tests/format.tests.mjs` with 110/110 passing suite.
- **Dedicated Recovery Volumes (`-rv[N]` & `rv[N]`)**:
  - Support for `-rv[N]` switch and `rv[N]` standalone command for multi-volume recovery volume sets (`.rev` files).
  - Multi-threaded RS16 Cauchy parity computation (`-mt`) with deterministic byte output.
  - Strict validation: fast fail with diagnostic error message when attempting to generate recovery volumes on single-volume archives.
  - Robust RAII `RevCleanupGuard` ensuring `.rev` temporary files and incomplete artifacts are scrubbed on error or exception.
- **Win32 Reparse Point & Junction Hardening**:
  - Unprivileged creation of Windows directory junctions using `FSCTL_SET_REPARSE_POINT` with mandatory `\??\` NT namespace prefix for `SubstituteName` and Win32 path for `PrintName`.
  - Defensive parser hardening: strict bounds checking for `PrintNameOffset`, `PrintNameLength`, `SubstituteNameOffset`, `SubstituteNameLength` against `bytes_returned` and `ReparseDataLength`.
  - Traversal breakout protection: added `is_reparse_or_symlink()` inspecting `FILE_ATTRIBUTE_REPARSE_POINT` to prevent directory junctions from bypassing `has_symlink_parent()` extraction sandboxing.
- **Fuzzing Harness Expansion & Seed Corpus**:
  - Expanded `fuzz_archive` and `fuzz_file_handle` harnesses to ingest seed corpora dynamically.
  - Generated comprehensive seed corpus for QuickOpen, metadata extra records, recovery records, and recovery volume sets.
- **WASM / JS Packaging & TypeScript Validation Polish**:
  - Guarded Worker tests against missing build artifacts for headless/non-emscripten environments.
  - Maintained complete TypeScript definitions for the in-memory archive API.

## [1.8.0] - 2026-09-17

### Added

- **QuickOpen (QO) Engine**: Full reader acceleration and writer serialization
  for RAR5 QuickOpen service blocks.
  - Writer: Contiguous header cache arena (`qo_arena`), structure CRC32
    verification, pre-sized payload buffers, and 10-byte fixed-width locator
    backpatching into `MainBlock`.
  - Reader: Instantaneous archive open probing `MainBlock` locator offsets and
    seeking directly to tail QO cache with defensive bounds checking, structure
    CRC validation, monotonic offset verification, and transparent fallback to
    sequential scanning on corrupt or partial caches.
  - Spec-compliant stripping: All archive mutation operations (`d`, `u`, `f`,
    `m`, `k`, `s`, `-rr`) automatically strip QuickOpen blocks and locators.
- **Three-Phase Multi-Threaded Parallel Extraction**: Decoupled parallel
  extraction architecture:
  - Phase 1: Parallel file decompression across worker threads (`-mt`).
  - Phase 2: Sequential restoration of symlinks, hardlinks, and junctions,
    guaranteeing link target files exist on disk before link creation.
  - Phase 3: Bottom-up directory metadata and timestamp restoration in reverse
    topological order (deepest directories first), preventing parent directory
    `mtime` clobbering.
- **Hardlink Deduplication** (`-oh`): Identifies duplicate hardlinks across
  Windows FileID (64/128-bit) and POSIX `(dev, ino)` pairs, storing subsequent
  instances as hardlink redirections rather than duplicate payloads.
- **Unix Permissions & Ownership** (`-ow`): Preserves and restores Unix UID,
  GID, user name, group name, and file permission bits with unprivileged
  `lchown`/`chmod` fallbacks.
- **SFX In-Place Conversion** (`s`): Converts archives to self-extracting
  executables using default or custom SFX stubs (`openrar s archive.rar`).
- **Recovery Record CLI Parity (`rr[N]`) & Switch Parity**:
  - Native support for the `rr[N]` command (e.g. `openrar rr5% arc.rar`).
  - Support for applying `-rr` and `-k` on existing archives without requiring
    file arguments.
  - Case-insensitive acceptance of WinRAR switches (`-qo`, `-qo+`, `-qo-`,
    `-am`, `-ams`).
- **Architect Review Workflows**: Bundled `architect-challenge` and `architect-walkthrough`
  principal solution architect auditing workflows.

### Fixed

- **QO+RR Locator Size Mismatch in `add_recovery_record`**: Fixed a critical
  header corruption bug where adding a recovery record to a QO-enabled archive
  preserved the QO block verbatim, creating a 10-byte locator expansion that
  shifted all internal entry offsets and broke WinRAR validation ("Main archive
  header is corrupt"). `add_recovery_record` now cleanly strips QO blocks and
  sets `locator_qo_offset = -1`.
- **RAII Temporary File Lifecycle**: Introduced `TempFileCleanupGuard` in
  `RecoveryWriter::add_recovery_record`, guaranteeing that temporary files are
  closed and unlinked on any error, early return, or unwound exception.
- **Cryptographic Memory Scrubbing**: Added `openrar::crypto::secure_wipe`
  (`SecureZeroMemory` on Windows / `explicit_bzero` on POSIX) preventing dead-store
  compiler elimination, and equipped `Rar5Keys` and `HeaderCryptReader` with
  automatic RAII memory-scrubbing destructors.
- **Path Traversal & Device Name Containment**: Hardened extraction target
  checking with purely algorithmic lexical containment (`is_lexically_contained`)
  and protected `make_safe_component` against null bytes, control codes,
  forbidden Windows characters, and trailing-whitespace DOS device stems.
- **Performance & Mechanical Sympathy**: Pre-sized QO serialization buffers in
  `ArchiveMutator::write_batch_add_ex`, eliminating $O(N)$ reallocations for
  large archives.

## [1.7.0] - 2026-09-17

### Added

- **NTFS Alternate Data Streams (ADS) Archiving & Extraction** (`-os`): Full
  support for NTFS alternate data streams on Windows. Archiving enumerates and
  stores streams as child service records (`HFL_CHILD` | `HFL_INHERITED`)
  with `FHEXTRA_SUBBLOCK` headers matching WinRAR 5 format. Extraction restores
  named data streams to destination files. Portable stubs ensure graceful
  fallback and non-Windows compatibility.
- **NTFS Security Access Control Lists (ACL) Archiving & Extraction** (`-ow`):
  Full support for Windows security descriptors on Windows. Archiving captures
  owner, group, DACL, and SACL descriptors into inherited security records;
  extraction applies stored security descriptors to created files and
  directories via Win32 security APIs.
- **BufferArchive Checksum Verification**: In-memory archive extractions now
  verify checksums authoritatively against BLAKE2sp digests, and CRC32
  checksums are verified (properly respecting the 0-sentinel flag for zeroed
  CRCs).
- **Regression suites**: Added automated tests for NTFS streams and security
  metadata, BufferArchive CRC/BLAKE2sp corruption detection, switch parity
  validation, C-ABI ↔ JS/TS error code synchronization (`errorsync.tests.mjs`),
  corrupted compressed payload extraction rejection, and streaming-verify over
  tweaked-checksum archives.

### Fixed

- **Multi-volume Writer Partial-write Cleanup**: Added RAII `VolumeCleanupGuard`
  to track created volume files during multi-volume archive creation, safely
  removing any orphaned volume parts if writing fails or is interrupted.
- **Header Writer Flag Preservation**: `HeaderWriter` now preserves `HFL_CHILD`
  and `HFL_INHERITED` flags when writing file and service headers, ensuring
  child records properly maintain hierarchical relationships.
- **Verification Asymmetry Sweep**: The bool `extract_entry` path verified
  stored payloads but wrote compressed payloads without CRC/BLAKE2sp validation.
  All extract paths now enforce uniform hash policies (BLAKE2sp authoritative,
  else CRC32). Encrypted entries with tweaked checksums (`0x0002`) are accepted
  cleanly after password verification. CLI `t` verifies encrypted entries via
  streaming when a password is provided.
- **Recovery & Mutator Temp Files**: Temp files (`.rr_tmp`, `.rep_tmp`,
  `.rev_tmp`) now use unique counter-based names created with `CreateNew` to
  prevent symlink pre-plant truncation attacks. Mutator delete/lock rewrite
  loops and `.rev` writers are exception-safe and remove temporary files on
  failure.
- **Header & Memory Allocation Caps**: `openrar_archive_handle_info` enforces a
  16 MiB allocation cap before reading archive comments from crafted header
  lengths.
- **Fuzzing Harnesses & CI**: Fixed allocation leak of `handle_list` in
  `fuzz_archive`, removed duplicate `main()` definition in `fuzz_file_handle`
  under libFuzzer builds, enabled duration parameter in `fuzz.yml`, staged seed
  fixtures properly, and pinned the CI formatting gate to `clang-format-18`.

## [1.6.0] - 2026-09-16

### Added

- **Installable CMake package**: `cmake --install` now ships the shared
  library, the CLI, the public headers, and a `find_package(openrar)` config
  exporting `openrar::openrar_dll` / `openrar::openrar` / `openrar::openrar_core`
  (GNUInstallDirs layout; library include dirs are export-clean via
  `BUILD_INTERFACE` generator expressions; `Threads` resolved through
  `find_dependency`). The public C ABI header moved from `src/dll/` to
  `include/openrar/openrar_dll.h` — consumers compiling with `-Iinclude` no
  longer reach into the source tree; `src/dll/openrar_dll.h` remains as a
  forwarding shim for internal translation units.
- **CLI overwrite query**: the documented default (`Prompt`) now actually
  asks — `existing file. Overwrite? [Y]es/[N]o/[A]lways/n[E]ver/[Q]uit` —
  instead of silently overwriting. `-y` answers Yes on every query;
  non-interactive stdin (pipes, CI runners) auto-answers Yes so scripted
  callers keep their previous behavior; `-o+` / `-o-` are now advertised in
  the help text, and `-o-` (skip existing) is applied as a pre-filter so the
  parallel extraction path honors it too.
- **CLI executable in release assets**: release zips now carry the CLI
  alongside the shared library and import library.

### Changed

- CI: the nightly fuzz job installs clang and passes it to CMake, so the
  `-fsanitize=fuzzer` harnesses really build in libFuzzer mode (they silently
  degraded to the standalone sweep under GCC), with a post-build guard that
  fails the job if any harness lacks libFuzzer. The writer-conformance job
  runs the full 11-suite Node test set; the WinRAR-oracle asserts in the
  volume/mutation/recovery/dictionary suites are `oracleAvailable()`-gated
  like roundtrip, and extraction destinations are platform-aware, so every
  suite is POSIX-clean while self-verification runs everywhere.

### Fixed

- **Extraction hardening**: `durable_write_to` retries the next temp suffix
  on `CreateNew` collision instead of aborting; every extraction-path
  filesystem call uses `error_code` overloads (including the multivolume
  chain scan's volume probes); a per-entry pre-open gate
  (`convert_self_links` + `has_symlink_parent` + destination-symlink removal)
  runs before any output stream is opened, so a symlink entry followed by a
  file entry can no longer divert the write; failed extractions remove their
  partial output (`FileUnlinker` RAII, `keep_broken` opt-in); the
  stored-payload file path (the CLI's extraction route) now verifies CRC32 —
  on both the contiguous and extent-stitch variants — instead of writing
  corrupted data successfully; encrypted entries stay unverified per the
  RAR5 rule that their header CRC32 does not hold the plaintext CRC.
- **Repair**: inline RR repair detects same-length payload corruption via
  parity syndromes, localizes damaged shards (cross-shard syndromes, header
  scan, CRC32 candidate verification) and reconstructs via Reed-Solomon,
  refusing ambiguous damage.
- **Format**: encrypted-header size VINT scan accepts up to 10 bytes with
  padded-VINT support (2 MiB headers no longer trip bad_password); AES-CBC
  primitives refuse non-block-aligned sizes instead of silently flooring
  (a short ciphertext on extraction now fails as corruption).
- **CLI/Windows**: wildcard arguments (`*`, `*.rar`) are expanded on Windows
  for add/update/freshen/move, `-r`-aware; `-r`, `-ol`/`-ol-`, `-ep1..3` and
  `--` are parsed and wired; the banner prints the project version instead of
  a hardcoded "1.0 (x64)"; the duplicate `-ed` help entry is gone.
- **Portability**: `openrar.hpp` compiles under C++20 (`u8_str` bridge for
  `path::u8string()`'s `char8_t` return); `/dev/urandom` opens with
  `O_CLOEXEC`.
- **API**: `extract_all` on an empty archive returns `RAR_OK` (DLL, C API and
  wasm layers) instead of a false `RAR_ERR_NOMEM`; parity buffer sizing is
  64-bit overflow-checked with a 2 GiB cap; the wasm JS/TS error surface now
  maps `MISSING_VOLUME` (-13) and `BUSY` (-14) instead of degrading them to
  generic `IO`.
- **Tests**: the golden BufferArchive verification block actually compiles
  now (its guard macro was defined nowhere); CLI tests stop creating a
  literal `nul` file on POSIX; new regressions for the corrupt-payload →
  `RAR_ERR_CRC_MISMATCH` mapping, partial-file removal, parent-is-file
  collisions, temp-collision retries, empty-archive extraction, padded VINTs,
  and parity buffer overflow caps.

## [1.5.0] - 2026-09-15

### Added

- **Extended entry metadata** (`OPENRAR_ABI_FEATURE_ENTRY_EX`, bit 5):
  `openrar_archive_handle_entry_ex` returns the fields the frozen 64-byte
  entry struct drops — host attributes, host OS, mtime/ctime/atime as
  FILETIMEs (UTC, 100 ns; both FHEXTRA_HTIME encodings supported —
  FILETIME-format passes through, unix-format converts), solid / encrypted /
  redirection / split / directory flags, dictionary size and the format
  version — with the redirection target as a malloc'd NUL-terminated string
  when present (`openrar_archive_entry_ex_free` frees it; `openrar_free`
  works too). File-mode handles only; buffer handles return
  `RAR_ERR_UNSUPPORTED_FEATURE`.
- **Archive-level info**: `openrar_archive_handle_info` reports main-header
  flags, volume index/count (always determinable — the file-mode open is
  strict), recovery record size, and the archive comment, which is read
  lazily at query time: stored-compressed comments decompress, and a
  payload failing its CRC or decode reports as absent with `RAR_OK` (a
  filesystem read failure is `RAR_ERR_IO`).
- **Refinements** (enhancement plan §4.3, all four): named window-size
  constants `OPENRAR_WINDOW_128K` … `OPENRAR_WINDOW_1M` with the
  bytes-vs-log2 unit difference documented;
  `RAR_ERR_PARTIAL_OK` documented verbatim (returned solely by
  `extract_all`); the thread-local error state documented on
  `openrar_last_error` / `openrar_archive_get_error`; the feature-bit
  registry now lists bits 0–5 and pins the reserve convention (future
  open-time options ship as `openrar_archive_open_file_ex` behind a new
  bit, never as signature changes).
- C++ wrapper: `ArchiveHandle::entry_ex(idx)` / `ArchiveHandle::info()` with
  `EntryEx` / `ArchiveInfo` value types (buffer handles throw
  `UNSUPPORTED_FEATURE`).
- Tests: `metadata_tests` (18th ctest target) — both htime encodings,
  flag coverage, redirection extra lifetime, lazy comment read, RR size,
  volume provenance, buffer-handle refusals.

### Notes

- All additive: `OPENRAR_DLL_API_VERSION` stays 1. Exports 43 → 46; feature
  bit 5 reserved and shipped. This completes the Crate request catalog —
  #6 (extended metadata) lands here; #1–#5 and #7 shipped in v1.2.0–v1.4.0.

## [1.4.0] - 2026-09-15

### Added

- **Atomic deletion** (`OPENRAR_ABI_FEATURE_MUTATION`, bit 4):
  `openrar_archive_delete_entries_file` deletes entries from an existing
  archive **by index** — indices are in the file-handle listing order (the
  sequence `openrar_archive_handle_list` reports on an `open_file` handle;
  file entries only, service headers never exposed). The DLL translates each
  index to the entry's header offset with its own strict reader and deletes
  by that identity, never by name, so entry names containing `*` / `?` are
  safe. The rewrite lands in a temp file, is flushed, and atomically
  replaces the original — untouched on any failure.
- **Batch add/replace**: `openrar_archive_add_files_file` appends files to an
  existing archive with 'u' semantics — incoming names override same-name
  entries (byte-exact UTF-8 compare after normalizing `\` to `/`; all prior
  instances stripped). `method ∈ {0,3,5}`, `window_log2 ∈ [1,4]` (create
  parity; ignored by stored entries). Directory sources become directory
  records (non-recursive). Added files are written unencrypted — password /
  `encrypt_headers` parameters are deliberately deferred.
- **Solid archives — suffix-only delete** (docs/invariants.md §1, now
  enforced): deleting a member of a solid run while a later member of that
  run is retained fails with `RAR_ERR_UNSUPPORTED_FEATURE` instead of
  silently orphaning the LZ chain — the same guard now backs the CLI's
  mask-based delete. Allowed shapes per run: untouched, suffix deletion,
  whole-run deletion. Replacement of any solid-block member (head included)
  is refused; replace the tail of a run via delete + add. Adding new names
  to a solid archive continues its stream.
- **`RAR_ERR_BUSY` (-14)**: the mutation exports pre-check every open
  file-mode handle in the process and fail up front when the target (or any
  volume of its set) is still held open — instead of an opaque Windows
  sharing violation during the final rename. Close handles, then mutate;
  hosts re-open after every mutation.
- **Refusals, all `RAR_ERR_UNSUPPORTED_FEATURE`**: locked (`MHFL_LOCK`),
  multi-volume (`MHFL_VOLUME`) and header-encrypted (`-hp`) archives (the
  mutation surface takes no password; "mutating header-encrypted archive
  requires password").
- Comment (CMT) preserved by both operations; QuickOpen locators stripped;
  recovery records copied verbatim (not recomputed — treat as absent after a
  mutation).
- C++ wrapper: `delete_entries(path, indices)` and `add_files(path, files,
  AddOptions)` free functions mirroring `create_archive`'s ergonomics.
- Tests: `mutation_tests` (17th ctest target) pins the index-space identity,
  solid delete/replace guards, 'u' semantics, atomicity on failed batches,
  the `RAR_ERR_BUSY` handle collision, validation parity and CMT/QO
  behavior. `fuzz_file_handle` gained a mutation leg (delete/add/re-open
  against arbitrary bytes).

### Notes

- All additive: `OPENRAR_DLL_API_VERSION` stays 1; no frozen export changed
  behavior. Exports 41 → 43; feature bit 4 reserved and shipped.
- The frozen `list_file` / `list_file_ex` walks surface comment/recovery
  service blocks as entries and are therefore NOT the delete index space on
  such archives — hosts must list via a file handle (docs/dll-integration-spec.md
  §6.12).

## [1.3.0] - 2026-09-15

### Added

- **File-mode handles** (`OPENRAR_ABI_FEATURE_FILE_HANDLE`, bit 3): the
  streaming reader is now reachable from the DLL. `openrar_archive_open_file`
  opens a scan-once handle over an archive **on disk** — the file stays open
  for the handle's lifetime, headers are walked exactly once, and
  encrypted/solid/multi-volume archives are supported (the buffer handle
  surface keeps its frozen MVP semantics). Passwords enter at open (required
  up front for `-hp`, verified lazily per entry via constant-time PswCheck
  for `-p`); progress/cancel cover the open-time scan; middle-volume paths
  rewind to the derived first volume. The existing handle exports dispatch
  on handle kind: in-memory extract on file handles is capped at 256 MiB
  (`RAR_ERR_NOMEM` above), `extract_all` is `UNSUPPORTED_FEATURE` on file
  handles, and `handle_list` exposes file entries only (service headers are
  internal blocks).
- **Streaming extraction with progress/cancel/durability**:
  `openrar_archive_handle_extract_to_path` writes straight to disk with byte
  progress (uncompressed produced vs `entry.size`), cancel per output chunk,
  and DLL-owned durability — `dest.openrar-tmp.<pid>.<seq>` opened
  CREATE_NEW, flushed (FlushFileBuffers/fsync), atomically renamed; abort or
  failure deletes the temp and never leaves a partial destination. Extracting
  onto the archive (or any volume of its set) is rejected up front.
- **Streaming integrity test**: `openrar_archive_handle_test` verifies
  CRC32 / BLAKE2sp without retaining output — fixed small RAM regardless of
  entry size (stored entries stream in 64 KiB chunks). Encrypted entries are
  verified through chunked AES-256-CBC decrypt (CBC IV carried across
  slices) via PswCheck/MAC — wrong password is `RAR_ERR_BAD_PASSWORD`, never
  `CRC_MISMATCH`, and plaintext is never surfaced.
- **Solid archives**: out-of-order and repeated extraction are correct — the
  reader transparently decodes the solid run prefix through a discard sink
  (catch-up); in-order extraction remains the fast path. Progress stays at
  (0, entry.size) during catch-up; the handle stays usable after any abort.
- **Multi-volume sets**: transparent extent stitching across `.partNN.rar`
  volumes (primary held open, secondaries opened per access); missing
  volumes fail the open or the extraction with the new
  `RAR_ERR_MISSING_VOLUME` (-13) and the offending path in the error detail.
- C++ wrapper: `ArchiveHandle(path, password, progress, cancel, user)`
  constructor plus `extract_to_path` / `test` methods.
- `docs/invariants.md`: the pinned engineering contracts (solid block, RAM
  ceiling, volume lifetime, callback/cancel, durability, key hygiene).
- Fuzzing: new `fuzz_file_handle` harness (file surface, hostile volume
  naming, password variants, decompression-bomb cancel guard) wired into the
  nightly fuzz job with the checked-in fixtures as seeds.

### Notes

- All additive: `OPENRAR_DLL_API_VERSION` stays 1; no frozen export changed
  behavior (the CLI's tolerant missing-volume open behavior is preserved;
  only the strict file-handle surface enforces complete sets). Exports
  38 → 41. See `docs/dll-integration-spec.md` §6.11.

## [1.2.0] - 2026-09-15

### Added

- **Password listing of header-encrypted archives**:
  `openrar_archive_list_file_pw` streams an archive from disk and, when it
  carries a `HEAD_CRYPT` block, derives keys from the supplied password
  (PBKDF2) and decrypts every following header (AES-256-CBC). Wrong password
  → `RAR_ERR_BAD_PASSWORD`; no password on a header-encrypted archive → the
  existing `RAR_ERR_ENCRYPTED` early signal. In this mode file entries with
  encrypted payloads are reported (`is_encrypted = 1`) and the walk
  continues — `-hp` implies encrypted file data, so rejecting them would
  defeat the purpose. Negotiated via `OPENRAR_ABI_FEATURE_LIST_PASSWORD`;
  the frozen v1.1.0 listing semantics are untouched. There is deliberately
  no password variant of the in-memory listing (documented in the header).
- **Callbacks on the handle-API scan**: `openrar_archive_open_ex` runs the
  scan that happens at open time with byte progress and cancel (cancelled →
  handle 0 with an "open aborted" detail). Negotiated via
  `OPENRAR_ABI_FEATURE_HANDLE_OPEN_PROGRESS`.
- C++ wrapper: `list_archive_file(path, password, ...)` overload and
  `ArchiveHandle(data, size, progress, cancel, user)` constructors.

## [1.1.0] - 2026-09-14

### Added

- **Progress/cancel on the archive-listing APIs** (additive, new exports
  only): `openrar_archive_list_file_ex` and `openrar_archive_list_ex` take the
  existing `openrar_progress_cb` / `openrar_cancel_cb` convention. Progress is
  byte-based — `done` = archive bytes consumed vs. `total` = archive size,
  polled between header blocks and during the SFX scan, with one final
  `(total, total)` on success — because RAR has no central directory and an
  entry-count denominator cannot work. Cancel is polled between header
  blocks; a non-zero return yields `RAR_ERR_ABORTED` with all outputs left
  untouched and nothing partial allocated.
- **Streaming file listing**: `openrar_archive_list_file_ex` walks the archive
  on disk instead of slurping it into memory, so listing multi-GB archives no
  longer materialises them in RAM and aborts stay responsive while the walk
  seeks across slow (network) storage. The header-walk state machine is now
  shared with the in-memory `BufferArchive::list` so both listing paths
  cannot drift apart.
- **Early password signal**: a header-encrypted archive (`HEAD_CRYPT`) now
  returns the new `RAR_ERR_ENCRYPTED` (-12) from the `_ex` listing exports as
  soon as the block is reached, letting hosts prompt for a password
  immediately. The historical surfaces keep `RAR_ERR_UNSUPPORTED_FEATURE` for
  the same condition.
- **Capability negotiation**: `openrar_abi_features()` returns a feature
  bitmask (`OPENRAR_ABI_FEATURE_LIST_PROGRESS`). `OPENRAR_DLL_API_VERSION`
  stays at 1 by policy — hosts negotiate additive exports via the feature bit
  or `GetProcAddress`, never via the version probe (`docs/versioning.md`).
- C++ wrapper overloads `list_archive(rar, progress, cancel, user)` and
  `list_archive_file(path, progress, cancel, user)`.

## [1.0.126] - 2026-09-13

First release on the public repository (github.com/geometric-dev/openrar).
Rolls up the initial CI bring-up: the codebase had never run under hosted CI,
and the first runs surfaced five platform correctness bugs alongside the
expected workflow fixes.

### Fixed

- **ARM64 CRC-32 produced wrong checksums on Apple silicon** — the ARMv8 CRC
  instructions chain the accumulator in the same raw (pre-inversion)
  convention as the scalar table step; an erroneous double inversion
  corrupted every CRC when the hardware path dispatched (`arm_crc32=1`).
  This path only compiles on macOS, where it had never been exercised.
- **SFX modules built with the bundled `Default.SFX` stub failed in
  UnRAR** ("Main archive header is corrupt"): the stub binary embedded a
  literal RAR5 signature constant, and UnRAR locates the archive behind an
  SFX prefix with a naive first-match scan, stopping inside the module.
  The signature is now assembled at runtime from XOR-masked bytes; the
  literal no longer appears in any binary. WinRAR's own stubs avoid
  embedding it for the same reason.
- **SFX structural test parser**: the JS `findSig` helper locked onto the
  first signature match — inside a module that legitimately embeds one —
  and parsed garbage. Candidates are now validated (header CRC plus a
  main/crypt block type must follow), mirroring the C++ reader.
- POSIX portability: `<sys/stat.h>` include in `archive_mutator.cpp`;
  MSVC ARM64 include guards (`<arm_acle.h>` / `<immintrin.h>` are not
  available there).
- aarch64 GNU/Clang builds now request `-march=armv8-a+crypto`; the AES-256
  and SHA-256 kernels use the crypto intrinsics unconditionally on
  `__aarch64__` and generic cross toolchains don't enable the feature by
  default (Apple clang does).

### Changed

- CI: Windows legs pinned to `windows-2022` (`windows-latest` now ships
  only VS 2026, so the VS 2022 generator cannot configure); the
  `msvc-arm64` leg is cross-compile-only (x64 hosts cannot execute ARM64
  test binaries — aarch64 runtime coverage stays with the QEMU job); all
  third-party actions pinned to commit SHAs; dead `numa08/setup-ninja`
  replaced with `seanmiddleditch/gha-setup-ninja`; formatting gate pinned
  to `clang-format-18` and the tree reformatted with it; Linux test
  runners accept Ninja-style binary paths.
- Repository: `LICENSE` renamed from `license.txt` (acknowledgement footer
  moved out so GitHub detects MIT), trademark/non-affiliation notice added
  to the README, `.gitattributes` added for cross-platform line endings.

## [1.0.121] - 2026-09-10

First tagged release, cut 121 commits past the v1.0.0 baseline. Entries cover
everything since the 2026-08-31 baseline where WinRAR interoperability was
restored and verified and compression speed parity was regained; earlier
development history is not itemized here.

### Added

- **Shared library**: stable C ABI (`openrar_dll.h`) with a C++ wrapper,
  architecture-suffixed binaries (`openrar_x64` / `openrar_arm64`), and an
  integration spec with C#, Python, and Rust examples.
- **WebAssembly build**: in-memory RAR5 create/list/extract with a handle-based
  JS API and a canonical interface contract.
- **Streaming**: incremental block encoder, streaming decompression with
  extraction flush callbacks, and buffered in-memory archive read/write.
- **Multi-volume archives**: streamed multi-volume create, plus `.rev` recovery
  volumes with generation and repair matching WinRAR's shard layout.
- **SFX creation** (`-sfx[name]`): SFX module prepended on create.
- **Header encryption** (`-hp`): supported on write and read.
- **Extended metadata**: nanosecond high-precision times plus OWNER and
  VERSION header extras.
- **Interop gate** (`tools/interop_gate.py`): self-roundtrip, WinRAR
  cross-decode, and a full ctest run, enforced as a pre-commit hook and in CI;
  covers multi-volume and SFX archives.
- **Performance**: compression runs ~2-4x faster than WinRAR on the 50 MB
  benchmark suite; ~2x faster PBKDF2 via cached HMAC midstates; ~8x filter
  speedup on non-SIMD paths; faster crc64 and header reads; leaner per-literal
  token storage.
- **Test suite**: property-based tests, a deterministic shape-aware roundtrip
  fuzzer, a libFuzzer-ready decoder harness, decompression cross-validation,
  WinRAR conformance scripts, golden files, and known-answer tests.
- **Release process**: SemVer versioning with the patch component as a
  monotonic commit counter (`docs/versioning.md`), this changelog, and
  `project(VERSION)` as the single version source of truth.

### Fixed

Safety and robustness:

- Zip-Slip path traversal on extraction; hardlink and FILECOPY sources
  confined to the extraction root; archive-controlled names hardened for
  Windows filesystems; planted-symlink truncation blocked via unique temporary
  names; recovery-record directory conversion only touches links the reader
  itself created.
- Malformed-archive hardening: vint field validation, attacker-controlled size
  clamping, 64-bit recovery-record geometry, decompressor filter/window
  accounting, buffer-extract output budgets, and AVX2 dispatch gated on
  OS-level AVX state (OSXSAVE/XCR0).
- Crypto: constant-time password-check comparison, PBKDF2 iteration-count
  guard, SHA-NI digest self-check, and password-derived material wiped on
  teardown.
- C ABI: escaping C++ exceptions caught at every `extern "C"` boundary, struct
  packing hygiene, and stream callbacks dispatched outside the map mutex.

Correctness:

- WinRAR interoperability restored (absolute Huffman table lengths, BC max
  bits, window-size sync) and locked in by the interop gate.
- Copy-match overlap undefined behavior; encoder corruption past the window
  size on external-buffer sources; large-file compression (empty blocks,
  memory streaming, RLE overflow); compressor state reuse across instances;
  solid-entry decoder state persistence; stored-entry CRC32/BLAKE2sp
  verification.
- Data-loss safety: archive replacement made data-loss-safe; EINTR-safe POSIX
  I/O; 32-bit MSVC intrinsic fixes.

### Changed

- CI builds and publishes the shared library across the matrix and runs the
  hardened interop gate (strict multi-volume cross-check, no weak fallback).
- Volume-chain cap raised to 65535 volumes; SFX size bound raised to 64 MiB.

## [1.0.0] - 2026-08-31

Baseline (development state, not distributed): clean-room RAR5 archiver with
WinRAR interoperability verified by cross-decode and compression running 2-3x
faster than WinRAR on the 50 MB benchmark suite.
