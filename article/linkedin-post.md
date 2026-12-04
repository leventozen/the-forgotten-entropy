The private key never left the device. The device was air-gapped. The elliptic-curve cryptography and SHA-256 hashing worked exactly as intended. And yet, starting in July 2026, attackers reconstructed affected private keys offline and drained wallets.

On November 24, 2026, Coinkite published its full 18-page postmortem on the COLDCARD seed-generation incident (alongside Keylabs' October 15 independent binary review). Reading through the primary source code across COLDCARD's firmware, libNgU, and MicroPython, what struck me wasn't exotic cryptanalysis — it was a classic software-engineering integration failure:

- Production board headers set `#define MICROPY_HW_ENABLE_RNG (0)` because COLDCARD had its own STM32 TRNG driver.
- `libNgU` guarded against missing hardware RNGs with `#ifndef MICROPY_HW_ENABLE_RNG` — checking whether the macro was *defined*, not whether its value was nonzero.
- MicroPython checked `#if MICROPY_HW_ENABLE_RNG`, saw `0`, and silently linked `rng_get()` to its general-purpose software PRNG (`Yasmarang`) instead of the STM32 hardware TRNG.

The hardware TRNG stayed compiled into the binary for other callers. Seeds were valid 24-word mnemonics. Output passed statistical randomness tests (Keylabs confirmed the defective generator passes FIPS CRNGT, SP 800-90B RCT/APT, and SP 800-22). Reproducible builds faithfully reproduced the mislinked binary. And the bug survived more than five years and 15+ independent reviews.

To explore the underlying failure principles concretely — beyond hardware wallets — I built five self-contained, offline Java 21 experiments on synthetic data (`the-forgotten-entropy`):

- **Key length != security strength:** `java.util.Random` produces 256-bit keys from a 48-bit state; observing two consecutive `nextInt()` outputs recovered the state and predicted the unseen next 256-bit key in 30/30 trials (**0.074 ms median** on Apple M4, JDK 21).
- **Hashing != entropy creation:** Passing a restricted 2^16 synthetic input domain through `SHA-256` and `SHA-256d` produced textbook 49.97% single-bit avalanche diffusion — yet still yielded only 65,536 distinct outputs (`2^-240` of `2^256`), recovered offline in **1.52 ms** / **2.83 ms** median.
- **Uniform output != unpredictable:** Across 1,000,000 bytes, a completely deterministic `SHA-256(fixedSeed || counter)` stream (0 secret bits) scored empirical Shannon entropy `7.99985` bits/byte (`chi2 = 208.29`) and passed `10,000/10,000` distinct-byte checks — statistically indistinguishable from `SecureRandom` (`7.99982` bits/byte, `chi2 = 253.87`).
- **Silent fallback vs. fail-closed:** A misconfigured Java factory checking key presence (`containsKey`) instead of parsed value silently bound a weak PRNG while AES-256-GCM round-trips and all ordinary functional tests stayed green.

The engineering lesson applies to every backend service, PKI, KMS, or HSM integration: **functional tests and output statistics answer nearby questions. You have to verify entropy provenance on the actual production execution path — and fail closed when the approved provider isn't bound.**

Full primary-source analysis, reproducible Java 21 experiments, raw CSV/JSON results, and a key-generation review checklist:
https://github.com/leventozen/the-forgotten-entropy

*(Accompanying visual: `assets/entropy-path-architecture.png`)*

For engineers running key-generation services or HSM/JCA integrations in production: how do you verify today that your shipped artifact actually binds the entropy provider you think it does?
