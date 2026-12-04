# Experimental Findings and Security Engineering Recommendations

All numbers below come directly from the executed runs stored in [`results/summary.json`](../results/summary.json), [`results/experiment-b-offline-recovery.csv`](../results/experiment-b-offline-recovery.csv), and [`results/experiment-e-byte-frequencies.csv`](../results/experiment-e-byte-frequencies.csv).

---

## 1. Summary of Measured Results

### Experiment A — Same Key Length, Different Security Properties
- Both `java.util.Random` and `java.security.SecureRandom` (`NativePRNG` / `SUN`) generate syntactically identical **256-bit (32-byte)** keys.
- `java.util.Random` uses a documented **48-bit** LCG state (`281,474,976,710,656` total states). Two distinct 64-bit seeds differing only in bits 48–63 (`0x0000_1234_5678_9ABCL` and `0xDEAD_1234_5678_9ABCL`) produced the **exact same 256-bit key** (`highBitSeedCollisionConfirmed = true`).
- Observing just two consecutive 32-bit `nextInt()` outputs allowed full 48-bit state recovery and **exact prediction of the subsequent unseen 256-bit key in 30 / 30 measured runs** (`median = 0.074 ms`, `min = 0.004 ms`, `max = 0.210 ms`, `median candidates = 29,665` out of at most `65,536`).
- No fixed entropy figure is assigned to `SecureRandom`: its effective entropy depends on the operating system's entropy source and JCA provider (`NativePRNG / SUN` on macOS 15).

### Experiment B — Controlled Offline Recovery Over Bounded Synthetic Domains

| Synthetic Domain | Domain Size | Recoveries | Median Candidates | Median Time | Min – Max Time | Median Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| $2^{16}$ | `65,536` | `15 / 15` | `32,769` | **`3.42 ms`** | `0.73 – 5.24 ms` | `9.55M cand/s` |
| $2^{18}$ | `262,144` | `15 / 15` | `131,073` | **`11.11 ms`** | `2.18 – 18.67 ms` | `12.05M cand/s` |
| $2^{20}$ | `1,048,576` | `15 / 15` | `524,289` | **`48.15 ms`** | `7.47 – 84.50 ms` | `12.35M cand/s` |

- The `OfflineObserver` received **only** a 32-byte public verification tag (`SHA-256("LAB-PUBLIC-TAG-V1:" || secretKey)`) and never touched the `AirGappedKeyGenerator` instance, seed, or secret key.
- Every single trial (`45 / 45`) recovered the exact internal 256-bit secret offline.
- **Conceptual relation and boundary:** This illustrates the *mathematical structure* of offline key reconstruction against an air-gapped generator (a public commitment acting as an offline oracle over a small seed space). The analogy stops at the laboratory boundary: real Bitcoin wallets involve BIP-39 PBKDF2-HMAC-SHA512 (2,048 rounds), BIP-32/secp256k1 derivation, and hardware-specific state modeling, which are intentionally excluded here.

![Experiment B offline recovery scaling](../assets/experiment-b-offline-recovery.svg)

### Experiment C — Hashing Does Not Repair Weak Randomness
- Input domain: $2^{16} = 65,536$ synthetic integers (`16` bits).
- Cryptographic diffusion (1-bit input flip across 32,768 pairs): mean Hamming distance **`127.92 / 256` bits (`49.97%`)** — textbook avalanche behavior.
- Distinct outputs across the entire domain: **`65,536` for `SHA-256`** and **`65,536` for `SHA-256d`** — occupying $2^{16} / 2^{256} = 2^{-240}$ of the 256-bit output space.
- Offline preimage recovery over the bounded domain succeeded **`15 / 15`** times for both `SHA-256` (`median = 1.52 ms`) and `SHA-256d` (`median = 2.83 ms`). Double-hashing roughly doubled per-candidate work without adding a single bit of entropy.
- By contrast, mixing an independent 32-byte `SecureRandom` secret before hashing (`SHA-256(weakInput || independentSecret)`) immediately escaped the weak input domain (`independentEntropyMixingPreventsDomainMatch = true`).

### Experiment D — The Silent RNG Fallback
- With `entropy.secure.enabled=0`, `SecureRandomEntropySource` remained compiled and available on the classpath, yet `EntropySourceFactory.createVulnerable(...)` passed its presence-only guard (`containsKey`) and **silently bound `WeakLabPrngEntropySource`**.
- **Every ordinary functional check passed:**
  - Key length = 256 bits (`true`)
  - Consecutive keys distinct (`true`)
  - Distinct bytes in 32-byte key > 4 (`true`; key 1 had `28` distinct byte values)
  - Full `AES/GCM/NoPadding` encrypt/decrypt round-trip succeeded (`true`)
- Yet a second fresh service instance with the identical misconfiguration reproduced the **exact same AES-256 key byte-for-byte** (`deterministicKeyReproducedAcrossInstances = true`).
- Under `EntropySourceFactory.createFailClosed(...)` and provenance-enforcing `KeyGenerationService`:
  - `entropy.secure.enabled=0` threw `EntropyConfigurationException` (`rejectedDisabledFlagZero = true`).
  - A missing JCA provider/algorithm (`NON_EXISTENT_HW_DRBG` / `NON_EXISTENT_HSM_PROVIDER`) threw `EntropyConfigurationException` instead of silently falling back (`rejectedUnavailableProvider = true`), whereas the vulnerable factory silently fell back to `WeakLabPrngEntropySource`.
  - Valid configuration (`entropy.secure.enabled=true`) bound `SecureRandomEntropySource` (`NativePRNG / SUN`) and passed provenance verification.

### Experiment E — Random-Looking Does Not Mean Unpredictable (`1,000,000` Bytes Each)

| Generator | Unpredictable? | Empirical $H$ (bits/B) | Ones Ratio | $\chi^2$ (`df=255`) | Approx. $p$-value | `distinct > 4` (10k × 32B) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: |
| `secure_random` (`NativePRNG / SUN`) | **Yes** | `7.999817` | `0.500188` | `253.87` | `0.508` | `10,000 / 10,000` |
| `util_random_fixed_seed` (`0x0A8CE26FL`) | **No (0 secret bits)** | `7.999813` | `0.499954` | `259.82` | `0.405` | `10,000 / 10,000` |
| `sha256_fixed_seed_counter` (`0x0A8CE26FL`) | **No (0 secret bits)** | `7.999850` | `0.499929` | `208.29` | `0.985` | `10,000 / 10,000` |

- Notice the empirical takeaway: on this 1 MB sample, the completely deterministic `SHA-256` fixed-seed stream achieved **higher empirical Shannon entropy** (`7.999850` vs. `7.999817`) and **tighter bit balance** (`0.499929` vs. `0.500188`) than `SecureRandom` — while possessing **zero cryptographic unpredictability**.

![Experiment E byte-frequency uniformity](../assets/experiment-e-statistical-indistinguishability.svg)

---

## 2. Security Engineering Recommendations

These lessons apply directly to backend services, PKI/certificate authorities, KMS/HSM integrations, payment processors, and embedded firmware — far beyond cryptocurrency wallets.

1. **Use approved cryptographic APIs exclusively — forbid general-purpose PRNGs on security paths.**
   Enforce static-analysis rules (e.g., Error Prone, SpotBugs, Semgrep, clang-tidy) that fail builds if `java.util.Random`, `ThreadLocalRandom`, `SplittableRandom`, `Math.random()`, `rand()`, or `random()` appear in key-generation, token, nonce, salt, or session-ID packages.
2. **Make configuration fail-closed and value-checked — never presence-checked.**
   Never guard security-critical features with existence checks (`#ifndef`, `containsKey`, `os.Getenv(k) != ""`). Parse explicit boolean/enum values, reject unrecognized or disabled values at startup/compile time, and default to **refusing to run** rather than silently degrading.
3. **Eliminate insecure fallbacks from production artifacts entirely.**
   If a non-cryptographic fallback exists for tests or unsupported platforms, isolate it in test sources (`src/test/`) or exclude/poison its symbols in production builds (just as Coinkite poisoned `pyb_rng_yasmarang` and excluded `stm32/rng.o`). Code that is not linked into the release artifact cannot be accidentally invoked.
4. **Verify entropy provenance at build time, startup, and runtime.**
   - In JVM services: log and assert `secureRandom.getProvider().getName()` and `secureRandom.getAlgorithm()` at startup against an explicit allowlist (e.g., `SUN`/`NativePRNG`, `DRBG`, or your configured FIPS/PKCS#11 provider).
   - In native/embedded builds: inspect the **linked binary or object files** (`nm`, `objdump`, relocation/call-graph checks) in CI so that symbol resolution across submodules/dependencies is proven rather than assumed.
5. **Test the actual production execution path with negative controls.**
   Ordinary unit tests that inject mock `EntropySource` doubles or only check key length and encrypt/decrypt success will never detect a miswired production factory. Write integration tests wired with the **real production DI/configuration graph** — and include a negative-control test confirming that disabling or breaking the approved provider causes a hard failure.
6. **Inspect shipped artifacts and dependency boundaries (including submodules/transitives).**
   Reproducible builds prove *consistency with source*, not *absence of integration bugs*. Whenever a security audit or CI gate inspects a codebase, ensure all git submodules, vendored C libraries, and transitive JCA/JNI dependencies are populated and traced end-to-end into the shipped binary.
7. **Treat statistical randomness checks as hardware-health monitors, not security proofs.**
   NIST SP 800-90B RCT/APT and SP 800-22 detect stuck hardware registers or gross bias; they cannot detect a deterministic or low-entropy seed. Always pair output health checks with **entropy-source provenance verification**.
8. **Design HSM and KMS integrations to fail closed on provider initialization.**
   An enterprise HSM does not protect your service if an exception during PKCS#11 provider loading causes your application to silently fall back to an unapproved software provider or an unseeded local key generator. Pin the explicit JCA provider name on `KeyPairGenerator.getInstance(alg, provider)` / `SecureRandom.getInstance(alg, provider)` and abort startup if unavailable.
9. **Plan for key rotation and revocation when key generation is compromised.**
   Patching a weak RNG bug **never heals keys already generated under the defective build**. Production key-management systems should tag keys with **generation metadata** (service version, artifact digest, entropy provider/HSM slot, creation timestamp) so that if a generation flaw is ever discovered, affected keys can be precisely enumerated, rotated, and revoked without guessing.

---

## 3. Practical Key-Generation Review Checklist

Use this checklist when reviewing any backend service, library, or firmware that generates cryptographic keys, master secrets, tokens, or nonces:

- [ ] **API hygiene:** Does every key/nonce/token path call an approved CSPRNG (`SecureRandom`, OS `getrandom()`, FIPS/HSM DRBG) with zero reachability to `java.util.Random` or non-cryptographic PRNGs?
- [ ] **No silent fallback:** If the configured RNG/HSM/PKCS#11 provider is missing, misconfigured, or throws an error, does the service **fail closed** (halt/throw) rather than falling back?
- [ ] **Value-checked guards:** Are all feature flags, preprocessor macros, and environment variables controlling crypto backends validated by **parsed value** (not merely presence/definedness)?
- [ ] **No truncation on reseeding/mixing:** Are full digest widths preserved when conditioning or combining entropy sources (e.g., full 256-bit digest rather than truncating to 32 bits)?
- [ ] **Build & artifact verification:** Does CI verify the **actual resolved implementation** (linked symbol, DI bean binding, or JCA provider class) in the production artifact — including across submodules and transitive dependencies?
- [ ] **Negative-control security tests:** Does the test suite include a test that deliberately misconfigures or removes the approved entropy provider and asserts that startup or key generation fails?
- [ ] **Independent entropy provenance (high-assurance):** For high-value root keys (e.g., root CAs, HSM master domains, hardware wallets), is entropy provenance audited down to the hardware/OS noise source and startup self-test?
- [ ] **Key-generation lineage metadata:** Are generated keys tagged with firmware/service version and provider metadata so compromised cohorts can be accurately identified and rotated?
