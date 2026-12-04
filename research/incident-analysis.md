# Incident Analysis: The 2026 COLDCARD Seed-Generation Failure

## 1. Epistemic Framework

Because security incidents involving non-custodial hardware wallets attract conflicting numbers and rapid speculation, this analysis explicitly separates claims by evidentiary status:

| Label | Meaning |
| --- | --- |
| **Confirmed fact** | Directly verified in public source code, pinned commits, signed release artifacts, Keylabs' independent binary disassembly, or uncontested factual sections of Coinkite's postmortem. |
| **Vendor statement / estimate** | Reported by Coinkite in its July 30 technical backgrounder or November 23/24 postmortem, where independent external verification is either absent or explicitly out of scope. |
| **Independent estimate** | Published by third-party researchers (such as Block Engineering, Galaxy Research, or public Wave 1 analyses) using documented methodologies that remain subject to modeling assumptions or incomplete visibility. |
| **Technical inference** | Logical conclusion derived directly from verified source code and cryptographic properties. |
| **Unresolved hypothesis** | Plausible explanation discussed in the primary record without proof or attribution. |

Note on product classification: COLDCARD is a **non-custodial, Bitcoin-only hardware wallet** (signing device), not an enterprise Hardware Security Module (HSM) certified under FIPS 140-3 Level 3/4.

---

## 2. What Changed in March 2021

**Confirmed fact:** Prior to v4.0.0 (e.g., firmware v3.2.2 on Mk2/Mk3), COLDCARD generated wallet seed entropy through its board-specific STM32 hardware RNG path (`ckcc.rng_bytes()` -> board `random_buffer()`).

On **March 1, 2021** (commit `b18723dddb6d751c39978e4364b56b2414f68b47`, *"First pass w/ libNgU"*), Coinkite migrated COLDCARD's embedded elliptic-curve cryptography to Bitcoin Core's `libsecp256k1` via an embedded MicroPython wrapper called `libNgU` (developed by Coinkite CTO Peter Gray under the pseudonym `Switck`). According to Coinkite's postmortem (§1.3), adopting `libNgU` both brought in `libsecp256k1` and removed the firmware's remaining GPL dependency.

During that migration, wallet seed generation changed from calling `ckcc.rng_bytes()` to calling `random.bytes(32)`, which `shared/random.py` routed to `ngu.random.bytes()`. The change appeared in the v4.0.0 source lineage (March 17, 2021, per Block's timeline; Coinkite notes v4.0.0 was not distributed as a signed public binary) and shipped in the first signed public release of the series, **v4.0.1, on March 29, 2021**.

The cryptographic library choice (`libsecp256k1`) was sound. The build and symbol-binding integration around `ngu.random` was not.

---

## 3. Anatomy of the Failure Across Four Layers

A critical aspect of this incident is that **no hardware component failed at runtime**, and **there was no intentional runtime fallback** from a hardware TRNG to a software PRNG. Instead, four distinct layers interacted silently:

### 3.1 Configuration Layer (`mpconfigboard.h`)
**Confirmed fact:** Because COLDCARD shipped its own board-specific STM32 hardware RNG driver (`stm32/COLDCARD/rng.c`, exposing `random32()` and `random_buffer()` to Python as `ckcc.rng_bytes`), the production board configuration headers explicitly disabled MicroPython's built-in STM32 RNG driver:

```c
// We have our own version of this code.
#define MICROPY_HW_ENABLE_RNG (0)
```

This definition appeared in the normal production board headers (`stm32/COLDCARD/mpconfigboard.h`, `stm32/COLDCARD_MK4/mpconfigboard.h`, and `stm32/COLDCARD_Q1/mpconfigboard.h`).

### 3.2 Compilation / Preprocessor Layer (`libngu/ngu/random.c` vs. `micropython/ports/stm32/rng.c`)
**Confirmed fact:** In the pinned `libNgU` source (`ngu/random.c`, lines 22–31, commit `cf1988aa54969a7d2dcef261ee664a41a7013262`), the STM32 build guard checked **macro definedness** rather than **macro value**:

```c
#ifdef MICROPY_PY_STM
// ports/stm32/rng.c
extern uint32_t rng_get(void);
# define CHIP_TRNG_SETUP()
# define CHIP_TRNG_32()         rng_get()

# ifndef MICROPY_HW_ENABLE_RNG
# error "get a HW TRNG plz"
# endif
#endif
```

Because `MICROPY_HW_ENABLE_RNG` *was* defined (with value `0`), `#ifndef MICROPY_HW_ENABLE_RNG` evaluated to **false**, and the `#error` directive never triggered.

Meanwhile, upstream `micropython/ports/stm32/rng.c` (introduced upstream in May 2018, commit `f68e722005`) tested the macro's **truth value**:

```c
#if MICROPY_HW_ENABLE_RNG
uint32_t rng_get(void) {
    // Enables STM32 RNG peripheral and reads RNG->DR
    ...
}
#else
STATIC uint32_t pyb_rng_yasmarang(void) { ... }
uint32_t rng_get(void) {
    return pyb_rng_yasmarang();
}
#endif
```

Because `0` is false in `#if`, MicroPython compiled its general-purpose non-cryptographic software PRNG (**Yasmarang**, by Ilya Levin) and exported it under the exact function signature `uint32_t rng_get(void)`.

### 3.3 Library Integration & Link Layer
**Confirmed fact:** COLDCARD's own hardware RNG driver exported `random32()` and `random_buffer()`, not a global `rng_get()`. Consequently, when the linker resolved `libNgU`'s `extern uint32_t rng_get(void)`, there was no missing-symbol error and no duplicate-symbol conflict: it bound cleanly and silently to MicroPython's `rng_get()` -> `pyb_rng_yasmarang()`.

The intended board-specific STM32 TRNG driver remained present in the compiled binary and was still invoked by callers using `ckcc.rng_bytes()`, which created a false sense of assurance during casual inspection.

### 3.4 Runtime Execution Layer
**Confirmed fact:** Inside `libngu/ngu/random.c`, `my_random_bytes()` drew 32-bit words from `CHIP_TRNG_32()` (`rng_get()`) and XORed each word with a *second* software Yasmarang instance (`my_yasmarang()`, initialized with public constants `yasmarang_pad = 0x0a8ce26f`, `yasmarang_n = 69`, `yasmarang_d = 233`, `yasmarang_dat = 0`):

```c
uint32_t chip = CHIP_TRNG_32();   // Resolved to MicroPython's pyb_rng_yasmarang()
if (chip == last) {
    mp_raise_OSError(MP_EFAULT);  // Passes trivially on deterministic PRNG output
}
last = chip;
chip ^= my_yasmarang();           // XOR of two deterministic software PRNGs
```

Keylabs confirmed via GNU `objdump` disassembly of a pre-fix signed binary (`Mk5 5.5.1`) that the active generator performed pure register arithmetic seeded from RAM/constants and never read the STM32 hardware RNG data register (`0x50060808`).

In MicroPython's pinned fallback implementation, `pyb_rng_yasmarang()` was initialized once on first call from device identity and timer registers:
- `pad = UID_low32 ^ SysTick->VAL`
- `n = RTC->TR`
- `d = RTC->SSR`
- `dat = 0`

On **Mk2/Mk3 (v4.0.1–v4.1.9)**, no additional hardware entropy was mixed into `ngu.random`.

On **Mk4/Mk5/Q** (starting with commit `01cb43f7` in March 2022, shipped in Mk4 v5.0.0), boot code read 32 bytes from Secure Element 1 (`SE1`) and 8 bytes from Secure Element 2 (`SE2`, a static per-device ROM-options value), computed `sha256d(a + b)`, **truncated the 256-bit digest to its first 4 bytes (32 bits)** via `ustruct.unpack('I', n[0:4])`, and passed that single 32-bit integer to `ngu.random.reseed(n)`. That function overwrote only `yasmarang_pad` in `libNgU`'s `my_yasmarang()` — leaving MicroPython's fallback and the other state variables untouched.

Finally, wallet seed generation executed:

```python
seed = ngu.random.bytes(32)
assert len(set(seed)) > 4
return ngu.hash.sha256d(seed)
```

---

## 4. Intended vs. Effective Entropy

| Generation / Firmware | Intended Security Target | Coinkite Internal Estimate | Block Independent Search-Space Analysis | Keylabs Position |
| --- | --- | --- | --- | --- |
| Mk1; Mk2/Mk3 `<= v3.2.2` | 128-bit target (256-bit raw seed for 24 words) | Unaffected (STM32 TRNG via `ckcc.rng_bytes`) | `~2^256` | Out of regression scope |
| Mk2/Mk3 `v4.0.1–v4.1.9` | 128-bit target | **~40 bits** *(vendor estimate)* | `2^0` if UID, timers & call history known; `~2^16.3` for SysTick alone (80,000 values); `< 2^40.7` loose independent-field ceiling *(independent estimate)* | Did not independently quantify bits |
| Mk4/Mk5/Q pre-fix (`< 5.6.0`, `< 1.5.0Q`, `< 6.6.0X`, `< 6.6.0QX`) | 128-bit target | **~72 bits** *(vendor estimate)* | `<= 2^32` (avg `~2^31`) once fallback state & call history fixed; `< 2^73.3` loose independent-field ceiling (explicitly *not* 73-bit cryptographic security due to correlated/static timers) *(independent estimate)* | Explicitly notes ~72-bit figure was **not independently established** |
| Any affected firmware + `>= 50` fair, private dice rolls | Independent user entropy | Not weakened by this RNG defect | Bypassed / isolated by independent user entropy (`50 * log2(6) ≈ 129.25` bits) | Separate path |

**Technical inference:** Block Engineering's analysis highlights a subtle trap in entropy accounting: multiplying maximum ranges (`120,000` SysTick values × `86,400` RTC seconds × `256` subseconds × `2^32` reseed `≈ 2^73.27`) treats correlated or potentially static registers as independent uniform random variables. When `RTC` is uninitialized or correlated with boot timing and `UID_low32` is constrained or known, the effective search space shrinks dramatically below the naive upper bound.

---

## 5. Why Seeds Appeared Valid and How Offline Reconstruction Worked

1. **Syntactic validity:** Any 128-bit or 256-bit byte array becomes a completely valid BIP-39 mnemonic once its SHA-256 checksum bits are appended. There is no structural property of a 24-word mnemonic that reveals whether its input came from a hardware TRNG or a 32-bit-seeded software PRNG.
2. **Hashing masked structure:** Applying `ngu.hash.sha256d(seed)` transformed the 32-byte PRNG output into a uniformly distributed 256-bit digest, while leaving the number of reachable seeds strictly bounded by the number of reachable PRNG states (`|H(S)| <= |S|`).
3. **Health and statistical checks passed:** Adjacent-word equality (`chip == last`) and distinct-byte checks (`len(set(seed)) > 4`) pass trivially on Yasmarang. Crucially, Keylabs simulated the defective generator and confirmed it passes **FIPS CRNGT**, **NIST SP 800-90B RCT/APT**, and **NIST SP 800-22** statistical tests.
4. **Offline attack without device compromise:** **Confirmed fact:** No COLDCARD device was remotely accessed, hacked, or physically compromised. **Technical inference:** In public-key cryptocurrency systems, any funded address, public key, or extended public key (`xpub`) serves as an **offline verification oracle**. An attacker who models the constrained PRNG state space (initial state, timer distribution, call count, and—on Mk4/Mk5/Q—the 32-bit reseed) can generate candidate seeds entirely offline on commodity or accelerated compute, derive public keys/addresses, and match them against funded on-chain outputs or known target addresses. Once a match is found, the attacker possesses the exact private key and can sign valid spend transactions without ever touching the air-gapped hardware wallet.

---

## 6. Why Five Years of Scrutiny Missed It

Between March 2021 and July 2026 (1,949 days), COLDCARD firmware had public source code, 54 contributors, reproducible builds, signed manifests, and **at least 15 independent review and security-research efforts** documented in Coinkite's postmortem (§1.6):

- **Paid pre-release Mk4 review** (Lazy Ninja, March 1–14, 2022) covering PIN handling, hardware boundaries, RNG, and entropy hardening.
- **Paid third-party review of Q** (early 2024).
- **Physical security reviews** by Ledger Donjon (Mk3 in 2023; DS28C36 SE2 in September 2023).
- **Adjacent entropy and build-tool reviews** (`adlererik`, `eugenesan`, `i5hi`, `mcudev`, `dmonakhov`).
- **Broad AI-assisted firmware review** by Rob Hamilton using the OpenAI Cybersecurity Harness (May 1 – June 26, 2026), which produced 85 candidate findings and led to multiple fixes, yet missed the RNG linkage defect.
- **Dedicated weak-RNG firmware review** by Nick Farrow (dated June 17, 2026), which expressly included weak RNG in scope and concluded the RNG path was sound.
- **General quality concern** raised by James O'Beirne in May 2025 recommending removal of `libNgU` — without identifying or documenting this specific RNG integration defect.

**Why every control missed it:** As Coinkite's postmortem (§2.2) states, *every existing check answered a nearby question rather than the critical one*:

- Functional tests checked that seeds were well-formed and signing worked.
- Statistical tests checked that the output looked uniform.
- Reproducible builds proved that the shipped binary matched the source tree — faithfully reproducing the mislinked binary!
- Source reviews saw COLDCARD's hardware STM32 TRNG driver in the repository and saw `#ifndef MICROPY_HW_ENABLE_RNG` in `libNgU`, without tracing **resolved link-time symbols across two separate git submodules** (`libNgU` and `micropython`) inside the final compiled binary.
- Even post-disclosure AI testing illustrated the submodule blind spot: on August 1, 2026, Christopher David (OpenAgents) ran the Loupe audit workflow against the pre-fix repo; its default checkout omitted git submodules and missed the bug, then found it once submodules were populated.

---

## 7. Timeline of Events

| Date | Event | Evidentiary Status |
| --- | --- | --- |
| May 2018 | Upstream MicroPython adds `pyb_rng_yasmarang()` software fallback in `ports/stm32/rng.c` (commit `f68e722005`). | Confirmed fact |
| Jan 28, 2021 | Vulnerable `#ifndef MICROPY_HW_ENABLE_RNG` guard exists in `libNgU` (`ngu/random.c`). | Confirmed fact |
| Mar 1, 2021 | Commit `b18723dd` integrates `libNgU` into COLDCARD firmware; seed generation moves from `ckcc.rng_bytes()` to `ngu.random.bytes()`. | Confirmed fact |
| Mar 17, 2021 | Firmware v4.0.0 source lineage contains the vulnerable path (not distributed as signed public binary per Coinkite). | Confirmed fact / Vendor statement |
| Mar 29, 2021 | **v4.0.1**, first signed public release with the vulnerable seed-generation path, ships. | Confirmed fact |
| Mar 1–14, 2022 | Paid pre-release Mk4 review (Lazy Ninja); Mk4 adds 32-bit truncated SE1/SE2 boot reseed (Mar 11, commit `01cb43f7`); Mk4 v5.0.0 ships (Mar 14). | Confirmed fact |
| 2022 – Jun 2026 | 15+ independent reviews, reproducible-build checks, physical reviews, May 2025 general `libNgU` concern, Rob Hamilton AI review (May–Jun 2026, 85 candidates), Nick Farrow review (Jun 17, 2026). None identifies the defect. | Confirmed fact / Vendor statement |
| Jul 27, 2026 | Full weights of Kimi K3 released publicly (context noted in postmortem §1.1/§2.4; **not an attribution**). | Confirmed fact (external context) |
| Jul 29, 2026 | Unexpected transactions draining affected wallets begin. | Independent reporting / Vendor statement |
| Jul 30, 2026 | Victims report thefts publicly. Coinkite, Block Engineering, and independent researchers identify root cause. Coinkite publishes advisory & technical backgrounder; quarantines factory stock. Block publishes technical analysis. | Confirmed fact |
| Jul 31, 2026 | Coinkite ships emergency hotfixes across all five tracks (`4.2.0`, `5.6.0`, `1.5.0Q`, `6.6.0X`, `6.6.0QX`) with build-time symbol verification (`rng-code-check`) and fallback removal. | Confirmed fact |
| Aug 14–24, 2026 | Galaxy Research reports `1,778.84 BTC` stolen across `>8,600` addresses (`8,865` attributed addresses by Aug 24) based partly on 190 claimants. | Independent estimate |
| Aug 20, 2026 | `5.6.1` / `1.5.1Q` add mandatory user entropy (65 timed key presses, 50 die rolls, or 128 coin flips), multi-source mixing (STM32 + SE1 + SE2), SHA-256 `Hash_DRBG`, boot-time RNG self-test, and fail-closed hardware RNG handling. | Confirmed fact |
| Sep 3 & Sep 30, 2026 | `5.6.2`/`1.5.2Q` restore `View TRNG Words` + public `verify_seed_mix.py`; `5.6.3`/`1.5.3Q` preserve the identical audited C RNG path. | Confirmed fact |
| Oct 15, 2026 | **Keylabs** publishes independent source-and-binary disassembly review confirming the vulnerability class is closed in `Mk5 5.6.2/5.6.3` and `Q 1.5.2Q/1.5.3Q` (with `Mk5 5.5.1` as negative control). | Confirmed fact (independent audit) |
| Nov 18, 2026 | Coinkite support review snapshot: 300 loss-related tickets matched to 242 requester accounts (~0.21% of estimated user base; duplicate review still open). | Vendor statement |
| Nov 23–24, 2026 | Coinkite publishes the 18-page NTSB-structured postmortem report (dated Nov 23; blog announcement Nov 24, 2026). | Confirmed fact |

---

## 8. How the Defect Was Corrected

Keylabs verified four independent provenance layers in the patched standard binaries (`Mk5 5.6.2/5.6.3` and `Q 1.5.2Q/1.5.3Q`), each sufficient on its own to prevent a recurrence of the mislinkage:

1. **Compile-time value-checked guard** (`libngu/ngu/random_backend.h`): replaces `#ifndef` with `#if MICROPY_HW_ENABLE_RNG != 1 && NGU_STM32_EXTERNAL_RNG_GET != 1` -> `#error`.
2. **Build-time fallback removal and symbol poisoning** (`mpconfigboard.mk`): replaces upstream `stm32/rng.o` with an empty object and defines `-Dpyb_rng_yasmarang=error-do-not-want-this`.
3. **Build-time link/relocation gate** (`stm32/shared.mk`, `rng-code-check`): inspects compiled object symbols with `nm` and verifies the relocation chain terminates at the board's hardware `rng_get`, failing the release build otherwise.
4. **Boot-time fail-closed self-test** (`rng_selftest()`): verifies before the VM enters normal operation that `rng_get()` reaches the STM32 hardware peripheral and hard-faults if it fails.

In addition, Coinkite upgraded `libNgU` to a **SHA-256 `Hash_DRBG` (NIST SP 800-90A)** seeded from 1,024 TRNG bits (XORing a fresh TRNG word into each output word), fixed the boot reseed truncation from 32 bits to the full 256-bit SE1‖SE2 digest, required user-supplied entropy on every new seed, and shipped `View TRNG Words` + `verify_seed_mix.py` for independent user verification.

**Crucial operational fact:** Upgrading firmware only protects *newly generated* seeds. Any seed generated on affected firmware without at least 50 independent private dice rolls remains weakened even after updating firmware, restoring, or moving the seed to another wallet; affected funds must be migrated to a newly generated seed.

---

## 9. Financial Impact and Attribution Boundaries

### Reported Impact Measures (Cannot Be Combined)
- **Coinkite support review (Nov 18, 2026):** 300 loss-related tickets linked to **242 requester accounts** (~0.21% of estimated COLDCARD user base; note Coinkite's Nov 24 blog post summary text mentions 236 accounts / ~0.2%, while Table 1.5 of the Nov 23 PDF gives 242 accounts as of Nov 18). Coinkite explicitly notes that duplicate review remained open and that because COLDCARD is non-custodial, unreported losses mean the true victim count is likely higher.
- **Public Wave 1 analysis (cited in postmortem §1.5):** At least **328 distinct reconstructed seed roots** in the first theft wave.
- **Galaxy Research (Aug 14 & Aug 24, 2026, cited in postmortem §1.1 & §1.5):** **1,778.84 BTC** stolen across more than 8,600 addresses (**8,865 attributed addresses** as of Aug 24), derived partly from direct contact with 190 individuals reporting alleged losses.

**Reliability assessment:** Because one seed derives many addresses, one user may control multiple seeds, claimants may duplicate reports, and non-custodial victims may never contact support, **no authoritative total of stolen funds or affected users exists across all theft waves**.

### Attribution
**Unresolved hypothesis:** Law enforcement and the Canadian Centre for Cyber Security have open investigations. Who discovered the bug, what tools they used, and who executed the thefts remain **unknown**. While Coinkite notes that the short interval between Kimi K3's full-weight release (July 27) and the first thefts (July 29) makes AI-assisted discovery a plausible hypothesis, Coinkite explicitly states that **this is not an attribution**, and post-disclosure LLM experiments (where models found the bug only with targeted prompts or populated submodules) do not prove how the original attacker discovered it.
