# Experimental Methodology and Measurement Notes

## 1. Execution Environment

All committed results in [`results/`](../results/) were captured from a single clean execution of `dev.levent.entropy.runner.ExperimentRunner` (`./mvnw -q test-compile exec:java`) on **December 4, 2026**:

| Property | Recorded Value |
| --- | --- |
| Timestamp (UTC) | `2026-12-04T14:27:09Z` |
| Java Runtime | OpenJDK `21.0.13.1` (Homebrew), 64-Bit Server VM (mixed mode, sharing) |
| Operating System | macOS `15.0` (`Darwin 24.0.0`, `aarch64`) |
| Hardware | Apple M4, 10 CPU cores, 16 GiB RAM (JVM max heap 4 GiB) |
| Default `SecureRandom` | `NativePRNG` (provider: `SUN`) |
| Strong `SecureRandom` | `NativePRNGBlocking` (provider: `SUN`) |
| Raw metadata | [`results/environment.json`](../results/environment.json) |

## 2. Scope and Ethical Boundaries

All five experiments run **strictly offline** on **synthetic data** and **deliberately weakened laboratory configurations**:
- No cryptocurrency key-derivation pipelines (BIP-39, BIP-32, secp256k1), no real addresses, no blockchain datasets, and no device-specific firmware reconstruction logic exist anywhere in this codebase.
- Experiment B searches small, artificially bounded synthetic domains ($2^{16}$, $2^{18}$, $2^{20}$) using a synthetic domain-separated SHA-256 tag.
- **No extrapolation:** Timing measurements in this repository are **illustrative security-engineering demonstrations**, not microbenchmarks (such as JMH) and **must not** be extrapolated into estimates of the financial cost, hardware requirements, or feasibility of attacking real-world wallets.

## 3. Timing Design, Warm-Up, and Variability

Java bytecode executes first in the interpreter and tier-1/tier-3 compilers before HotSpot C2 optimizes hot loops. Without warm-up, early measurements reflect compilation overhead rather than steady-state execution. Each timed experiment therefore separates warm-up iterations from measured runs and reports descriptive statistics (`min`, `median`, `mean`, `p95`, `max`, `stdDev`):

- **Experiment A (`KeyLengthVsSecurityExperiment`):** 10 warm-up recoveries followed by 30 measured recoveries of `java.util.Random`'s 48-bit state from two consecutive `nextInt()` calls across distinct synthetic seeds.
- **Experiment B (`OfflineSeedRecoveryExperiment`):** 3 warm-up runs followed by 15 measured trials per synthetic domain size ($2^{16}$, $2^{18}$, $2^{20}$). Synthetic target seeds are evenly spread across `[10%, 90%]` of each domain so that:
  - The median trial evaluates `~50%` of the domain (matching expected uniform linear-search work), and
  - The min–max range reflects target-position variance across the domain in addition to OS/JVM jitter.
- **Experiment C (`HashingDoesNotAddEntropyExperiment`):** Exhaustive distinct-output count and 1-bit avalanche measurement over all $2^{16} = 65,536$ synthetic inputs (32,768 adjacent bit-flip pairs), followed by 3 warm-up runs and 15 measured preimage recoveries for both single `SHA-256` and double `SHA-256d`.
- **Experiment D (`SilentFallbackExperiment`):** Deterministic behavioral and provenance verification comparing `EntropySourceFactory.createVulnerable(...)` against `EntropySourceFactory.createFailClosed(...)` under misconfiguration (`entropy.secure.enabled=0`), unavailable providers, and valid configuration.
- **Experiment E (`StatisticalIndistinguishabilityExperiment`):** Descriptive statistical profiling over `1,000,000` bytes (`8,000,000` bits) per generator across three generators (`SecureRandom`, fixed-seed `java.util.Random(0x0A8CE26FL)`, and fixed-seed `SHA-256(0x0A8CE26FL || counter)`), plus 10,000 non-overlapping 32-byte slices checked against `distinctBytes > 4`.

## 4. Sources of Measurement Variance

Observed timing spread in the committed CSV/JSON outputs reflects:
1. **Target position within the search domain** (Experiment B & C deliberately sample targets from 10% to 90% of the domain, producing an expected ~9x spread between earliest and latest hits).
2. **HotSpot JIT tier transitions and occasional GC/OS scheduling pauses** — visible for example in Experiment C's `SHA-256d` max trial (`13.91 ms` vs. `2.83 ms` median) and Experiment B's $2^{16}$ median throughput (`9.55M cand/s`) rising as C2 stabilizes across $2^{18}$ (`12.05M cand/s`) and $2^{20}$ (`12.35M cand/s`).
3. **Single-threaded JVM execution without CPU pinning or frequency locking**, appropriate for illustrative lab demonstrations rather than formal hardware benchmarking.

## 5. Statistical Computation Notes (Experiment E)

- **Empirical Shannon entropy (bits/byte):** $-\sum_{v=0}^{255} \hat{p}_v \log_2 \hat{p}_v$, where $\hat{p}_v = c_v / N$ for $N = 1{,}000{,}000$ bytes (maximum `8.0` bits/byte).
- **Pearson $\chi^2$ uniformity statistic:** $\sum_{v=0}^{255} (c_v - E)^2 / E$ with $E = N / 256 = 3906.25$ and `df = 255`.
- **Approximate upper-tail $p$-value:** Computed via the Wilson-Hilferty cube-root normal approximation for $\chi^2_{255}$ using Abramowitz & Stegun's rational `erfc` approximation.
- **Disclaimer:** These metrics are illustrative descriptive checks only; they do **not** constitute NIST SP 800-22 or SP 800-90B certification.
