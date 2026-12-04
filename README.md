# The Forgotten Foundation of Cryptography: Randomness

> **How a five-year-old firmware bug defeated air-gapped security — a practical security engineering investigation in Java 21.**

[![CI](https://github.com/leventozen/the-forgotten-entropy/actions/workflows/ci.yml/badge.svg)](https://github.com/leventozen/the-forgotten-entropy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)](LICENSE)
[![Java 21](https://img.shields.io/badge/Java-21-blue.svg)](pom.xml)

## Research Question

A cryptographic key may never leave an air-gapped device. The elliptic-curve math, symmetric ciphers, and hash functions may all work flawlessly. Statistical randomness tests and functional tests may all pass. **How can such a key still be reconstructed offline before anyone ever touches the device?**

This independent security engineering project investigates that failure mode through two lenses:
1. A primary-source analysis of the **2026 COLDCARD seed-generation incident** (postmortem published November 23–24, 2026), tracing how a March 2021 build-integration defect silently routed seed generation away from the STM32 hardware TRNG to MicroPython's software PRNG (`Yasmarang`) for over five years.
2. Five self-contained, offline **Java 21** experiments demonstrating the underlying mathematical and software-engineering principles on synthetic data — complete with executed measurements, machine-readable outputs, and fail-closed remediation patterns.

![Key Length vs. Effective Entropy vs. Actual Execution Path](assets/entropy-path-architecture.svg)

---

## Incident Summary (Primary-Source Verified)

Between **March 29, 2021** (`v4.0.1`) and **July 30, 2026**, affected COLDCARD hardware wallet firmware generated wallet seeds using MicroPython's deterministic software PRNG (`pyb_rng_yasmarang`) instead of the device's STM32 hardware TRNG:

- **What actually broke:** Production board headers defined `#define MICROPY_HW_ENABLE_RNG (0)` because COLDCARD had its own board-specific TRNG wrapper (`ckcc.rng_bytes`). When seed generation migrated to `libNgU` (`ngu.random.bytes`) in March 2021, `libNgU`'s compile-time guard used `#ifndef MICROPY_HW_ENABLE_RNG` — checking *definedness* rather than *value*. The guard silently passed, while MicroPython's `#if MICROPY_HW_ENABLE_RNG` evaluated `0` as false and linked `rng_get()` to `pyb_rng_yasmarang()`.
- **No runtime failure, no remote compromise:** The hardware TRNG was compiled into the binary and used elsewhere, yet wallet seed generation never called it. No COLDCARD device was remotely hacked; beginning **July 29, 2026**, attackers regenerated weak private keys offline.
- **Why five years of reviews missed it:** Over 15 independent review efforts (including paid audits, reproducible builds, statistical tests, and an AI-assisted review producing 85 candidate findings) checked nearby properties — TRNG code presence, well-formed mnemonics, output uniformity — without verifying **end-to-end symbol resolution across submodules in the shipped binary**.
- **Remediation:** Coinkite shipped fixes across all tracks on **July 31, 2026**, followed by mandatory user entropy, SHA-256 `Hash_DRBG`, full 256-bit SE reseeding, build-time symbol/relocation gates (`rng-code-check`), and boot-time fail-closed self-tests. On **October 15, 2026**, **Keylabs** independently verified the fix in source and disassembled signed standard binaries (`Mk5 5.6.2/5.6.3`, `Q 1.5.2Q/1.5.3Q`) with `Mk5 5.5.1` as negative control.

See [`research/incident-analysis.md`](research/incident-analysis.md) for the complete timeline, source-code excerpts, epistemic breakdown (confirmed facts vs. vendor estimates vs. independent analyses vs. unresolved hypotheses), and impact figures.

---

## Core Experimental Findings (Executed on Java 21 / Apple M4)

All results below were measured locally on **OpenJDK `21.0.13.1` (Homebrew)**, **macOS 15.0 (`aarch64`, Apple M4)**, with default `SecureRandom` provider **`NativePRNG / SUN`** (raw data in [`results/`](results/)):

| Exp | Focus | Key Measured Result |
| --- | --- | --- |
| **A** | Same 256-bit key length, different security | `java.util.Random` masks 64-bit seeds to 48 bits (distinct seeds collided identically); two consecutive `nextInt()` outputs recovered the full 48-bit state and predicted the unseen next 256-bit key in **`30 / 30`** trials (**`0.074 ms`** median, `29,665` median candidates). |
| **B** | Controlled offline attack on weak synthetic seed | Isolated `AirGappedKeyGenerator` exposed only a 32-byte public tag; `OfflineObserver` recovered **`45 / 45`** exact 256-bit secrets offline: **`3.42 ms`** median ($2^{16}$), **`11.11 ms`** ($2^{18}$), **`48.15 ms`** ($2^{20}$; ~`12.35M cand/s`). |
| **C** | Hashing does not repair weak randomness | Over $2^{16} = 65,536$ synthetic inputs, `SHA-256` showed **`49.97%`** 1-bit avalanche (`127.92 / 256` bits), yet `SHA-256` and `SHA-256d` still produced only **`65,536`** distinct outputs ($2^{-240}$ of $2^{256}$); preimage recovery succeeded **`15 / 15`** times (`1.52 ms` / `2.83 ms` median). |
| **D** | Silent RNG fallback vs. fail-closed design | With `entropy.secure.enabled=0`, a presence-checked factory (`containsKey`) silently bound `WeakLabPrngEntropySource` while **all functional checks passed** (256-bit length, distinct keys, `28` unique bytes, AES-256-GCM round-trip). Fail-closed factory rejected both `enabled=0` and missing providers with `EntropyConfigurationException`. |
| **E** | Random-looking != unpredictable (1 MB streams) | `SecureRandom` ($H=7.999817$, $\chi^2=253.87$, $p\approx 0.508$), fixed-seed `java.util.Random` ($H=7.999813$, $\chi^2=259.82$, $p\approx 0.405$), and fixed-seed `SHA-256` counter ($H=7.999850$, $\chi^2=208.29$, $p\approx 0.985$) all passed uniformity and `10,000 / 10,000` distinct-byte checks despite zero unknown entropy in the last two. |

---

## Build, Test, and Reproduce

Requires **Java 21** (Maven Wrapper `./mvnw` is included; no separate Maven installation needed).

```bash
# 1. Run all JUnit 5 functional and security-oriented tests
./mvnw test

# 2. Execute Experiments A–E and regenerate results/*.json and results/*.csv
./mvnw -q test-compile exec:java
```

To write results to a custom directory without overwriting the committed baseline:

```bash
./mvnw -q test-compile exec:java -Dexec.args="target/my-results"
```

---

## Repository Structure

```text
the-forgotten-entropy/
├── README.md
├── LICENSE                                  # MIT License
├── SECURITY.md                              # Responsible-use boundaries
├── pom.xml                                  # Java 21 + JUnit 5 (minimal dependencies)
├── mvnw / mvnw.cmd / .mvn/                  # Maven Wrapper (Maven 3.9.9)
├── .github/workflows/ci.yml                 # Automated JDK 21 build, tests & runner check
├── src/main/java/dev/levent/entropy/
│   ├── common/                              # Environment capture, timing stats, JSON writer
│   ├── expa/                                # Experiment A: Key length vs. internal state
│   ├── expb/                                # Experiment B: Controlled offline recovery
│   ├── expc/                                # Experiment C: Hashing vs. input entropy
│   ├── expd/                                # Experiment D: Silent fallback vs. fail-closed
│   ├── expe/                                # Experiment E: Statistical indistinguishability
│   └── runner/                              # Reproducible CLI runner exporting JSON/CSV
├── src/test/java/dev/levent/entropy/        # JUnit 5 tests (10 tests across Experiments A–E)
├── research/
│   ├── incident-analysis.md                 # Primary-source analysis & timeline
│   ├── cryptographic-background.md          # Min-entropy, DRBGs, hashing, air-gap limits
│   ├── methodology.md                       # Environment, warm-up, variance & statistical notes
│   ├── findings.md                          # Measured results, recommendations & review checklist
│   └── references.md                        # Primary incident reports, commits & standards
├── results/                                 # Committed raw JSON and CSV measurements
├── assets/                                  # Data-driven charts & architectural SVG/PNG diagrams
└── article/
    ├── full-article.md                      # Complete publication-ready technical article
    └── linkedin-post.md                     # Companion LinkedIn summary post
```

---

## Research Limitations & Responsible-Use Boundaries

- **Synthetic laboratory scope only:** All experiments run offline against small, artificially bounded synthetic domains. This repository contains **no** cryptocurrency wallet derivation code, real addresses, blockchain datasets, vulnerable firmware images, or cracking tools.
- **Illustrative timings only:** JVM measurements demonstrate algorithmic scaling and engineering behavior; they must not be extrapolated into estimates of real-world attack costs.
- **No unverified attribution or unsupported entropy claims:** Attribution of the 2026 COLDCARD thefts remains unknown under active law enforcement investigation. No fixed bit count is claimed for `SecureRandom`, and Keylabs' scope boundaries (four audited standard binaries; ~72-bit estimate not independently established) are preserved verbatim.

See [`SECURITY.md`](SECURITY.md) for responsible-use boundaries and [`research/references.md`](research/references.md) for all primary sources (Coinkite postmortem, Coinkite technical backgrounder, Keylabs review, Block Engineering analysis, NIST SP 800-90A/B/C, and RFC 4086).
