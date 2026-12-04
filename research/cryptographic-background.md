# Cryptographic Background: Entropy, State, and Unpredictability

This document connects the mathematical and architectural concepts required to understand why a system using strong ciphers, strong hash functions, and physical isolation can still fail catastrophically when its randomness foundation breaks down.

---

## 1. Randomness, Shannon Entropy, and Min-Entropy

In everyday engineering, "random" is often used loosely to mean "looks irregular" or "varies between runs." In cryptography, randomness means **unpredictability to an adversary**, formalized over a probability distribution $X$ taking values in a finite set $\mathcal{X}$.

Two entropy measures matter, and confusing them leads directly to flawed security estimates:

- **Shannon entropy** measures *average* uncertainty (in bits) across draws from $X$:
  $$H(X) = -\sum_{x \in \mathcal{X}} \Pr[X = x] \log_2 \Pr[X = x]$$
- **Min-entropy** measures *worst-case* unpredictability — specifically, the negative log-base-2 probability of the single most likely outcome:
  $$H_\infty(X) = -\log_2 \left( \max_{x \in \mathcal{X}} \Pr[X = x] \right)$$

For any distribution over $\mathcal{X}$, $0 \le H_\infty(X) \le H(X) \le \log_2 |\mathcal{X}|$, with equality only when $X$ is strictly uniform over $\mathcal{X}$.

**Why cryptography uses min-entropy (NIST SP 800-90B):** An attacker does not need to guess an *average* key — they succeed as soon as they guess the *most probable* keys first. Suppose a flawed generator emits the all-zero key with probability $1/2$ and a uniformly random 256-bit key with probability $1/2$. Its Shannon entropy is roughly $129$ bits (which sounds safe!), yet its min-entropy is only $H_\infty(X) = -\log_2(1/2) = 1$ bit: an attacker trying the all-zero key wins on the first attempt half the time. For this reason, **NIST SP 800-90B** evaluates entropy sources strictly using **min-entropy**, not Shannon entropy.

---

## 2. Key Length vs. Effective Entropy vs. Search Space

A pervasive mental error in software engineering is equating **output bit length** with **security strength**.

Suppose a key-generation pipeline produces a 256-bit key $K \in \{0, 1\}^{256}$ by evaluating a deterministic function $f : \mathcal{S} \to \{0, 1\}^{256}$ on an internal seed $S \in \mathcal{S}$:

$$K = f(S)$$

Regardless of whether $K$ is 128 bits, 256 bits, or 4,096 bits long, the set of reachable keys is the image $f(\mathcal{S})$, whose size satisfies:

$$|f(\mathcal{S})| \le |\mathcal{S}|$$

More fundamentally, by the **data-processing inequality** (for Shannon entropy) and the corresponding monotonicity bound for min-entropy, **no deterministic function $f$ can increase the entropy of its input**:

$$H(f(S)) \le H(S) \qquad \text{and} \qquad H_\infty(f(S)) \le H_\infty(S)$$

(Wait: note one precision detail for min-entropy — if $f$ is deterministic, every output $y$ has $\Pr[f(S) = y] = \sum_{s : f(s) = y} \Pr[S = s] \ge \max_{s : f(s) = y} \Pr[S = s]$, so $\max_y \Pr[f(S) = y] \ge \max_s \Pr[S = s]$, which proves $H_\infty(f(S)) \le H_\infty(S)$ unconditionally!)

This simple inequality explains three separate phenomena seen in the COLDCARD incident and reproduced in our Java experiments:

1. **Key length is an upper bound, not a guarantee.** A 256-bit key drawn from `java.util.Random` (whose internal state is 48 bits) can take at most $2^{48}$ values for its initial output — an exponentially tiny fraction ($2^{-208}$) of the $2^{256}$ key space.
2. **Hashing cannot repair weak randomness.** Applying `SHA-256` or `SHA-256d` to a seed selected from a domain of size $2^{32}$ yields a well-diffused 256-bit digest, yet at most $2^{32}$ digests can ever be produced. An offline attacker does not invert SHA-256 over $\{0, 1\}^{256}$; they evaluate SHA-256 forward over $\mathcal{S}$ until the derived public verification value matches.
3. **Reseeding is bottlenecked by input width and truncation.** In COLDCARD Mk4/Mk5/Q, even though Secure Element 1 supplied 32 bytes of authenticated randomness, truncating `sha256d(SE1 || SE2)` to 4 bytes (`n[0:4]`) capped the reseed contribution at $2^{32}$ possibilities (`<= 32` bits of min-entropy) before it ever reached the PRNG state.

### When *Does* Hashing Help? (Conditioning vs. Pure Hashing)
Deterministic hashing is still essential in real RNG designs, for **entropy conditioning** (NIST SP 800-90B §3.1.5 / SP 800-90C):
- **Compressing biased/oversampled noise:** If you collect 512 raw hardware bits that have $0.5$ bits of min-entropy per bit (256 bits total min-entropy spread over 512 biased bits), hashing them with SHA-256 concentrates that existing 256 bits of min-entropy into a nearly uniform 256-bit output. It did not *create* entropy; it removed bias from entropy that was already present.
- **Combining independent sources:** Hashing `SHA-256(sourceA || sourceB)` where `sourceB` contributes *fresh, independent* entropy (such as 50 private physical dice rolls, $\approx 129.25$ bits, or a working hardware TRNG) yields an output whose min-entropy is at least as strong as the strongest independent source (up to the hash output width). This is why COLDCARD seeds generated with 50+ fair, private dice rolls remained safe despite the broken device RNG path.

---

## 3. PRNG, CSPRNG, DRBG, and Hardware Entropy Sources

A complete cryptographic random bit generator (RBG) is a **layered architecture**, standardized in the **NIST SP 800-90 series** and **RFC 4086**:

1. **Physical Entropy Source / Noise Source (NIST SP 800-90B):**
   Harvests unpredictable physical phenomena — ring-oscillator jitter, thermal noise, avalanche noise, or (on general-purpose OSes) interrupt/hardware timing mixed with CPU hardware RNG instructions (`RDRAND`/`RDSEED`, ARM RNDR). Hardware TRNGs are **not automatically infallible**: they can suffer from clock misconfiguration, bias, stuck outputs, power/EM fault injection, or — as in COLDCARD — simply never being called due to a software integration bug.
2. **Non-Cryptographic PRNG:**
   Deterministic algorithms optimized for speed, simulation, or statistical distribution (e.g., `java.util.Random` 48-bit LCG, Mersenne Twister, Yasmarang). They provide **no cryptographic security guarantees**: observing a small amount of output often lets an attacker reconstruct the entire internal state and predict all past and future outputs.
3. **Cryptographically Secure PRNG (CSPRNG) / Deterministic Random Bit Generator (DRBG, NIST SP 800-90A Rev. 1):**
   Deterministic constructions built on cryptographic primitives — specifically `Hash_DRBG`, `HMAC_DRBG`, and `CTR_DRBG` — designed so that, *given a secret seed with sufficient min-entropy*, an adversary who observes arbitrarily many output bits cannot distinguish future outputs from uniform random bits or recover the internal state (**backtracking resistance**), and after reseeding with fresh entropy cannot predict future outputs even if an earlier state was compromised (**prediction resistance**).
4. **Full RBG Construction (NIST SP 800-90C, finalized September 2025):**
   Combines an SP 800-90B entropy source with an SP 800-90A DRBG, defining strict rules for initialization, health testing, reseeding, and failure handling.

**Critical nuance:** It is a mistake to claim *"software RNGs are insecure and hardware RNGs are secure."*
- A well-engineered OS/JCA CSPRNG (like Linux `getrandom()`, macOS `CCRandomGenerateBytes`, or Java's `SecureRandom` DRBG seeded from the OS entropy pool) is a **software DRBG** backed by hardware/system entropy and is the right default for nearly all backend applications.
- Conversely, having a silicon hardware TRNG on the board gives **zero protection** if a build flag prevents the key-generation path from reading it, or if raw hardware faults are ignored.

---

## 4. Computational Security Strength

A cryptographic primitive or key is said to provide $k$ bits of **computational security strength** when the best known attack requires on the order of $2^k$ operations. Modern symmetric and elliptic-curve deployments target at least $k = 128$ bits (e.g., AES-128, secp256k1, 128-bit BIP-39 seeds) or $k = 256$ bits for post-quantum margin against Grover's algorithm.

The security strength of an entire key-generation system is capped by its **weakest link**:

$$\text{Security Strength} \le \min\bigl(\text{Algorithm Strength},\; H_\infty(\text{Seed}),\; \text{Internal State Size}\bigr)$$

In the COLDCARD incident, `secp256k1` (~128-bit security against Pollard's rho) and `SHA-256` (256-bit preimage resistance) worked flawlessly. The effective security collapsed because $H_\infty(\text{Seed})$ dropped far below 128 bits.

---

## 5. Why Statistical Tests Cannot Prove Unpredictability

Statistical randomness suites — from simple byte-frequency and bit-balance checks up to **NIST SP 800-22** and **NIST SP 800-90B** online health tests (Repetition Count Test and Adaptive Proportion Test) — inspect **distributional uniformity** of an output sample.

They can catch catastrophic hardware malfunctions such as:
- A stuck register emitting constant bytes (`0x00000000`)
- Severe bit bias (e.g., 70% ones)
- Short repeating cycles

They **cannot**, even in principle, distinguish between:
- Output of a hardware-seeded `SHA-256 Hash_DRBG`, and
- Output of `SHA-256(0x0A8CE26F || counter)` or a fixed-seed Yasmarang stream!

Both streams are statistically flat across byte histograms, bit ratios, chi-squared tests, and empirical Shannon entropy (~7.9998 bits/byte). Keylabs explicitly confirmed this in its October 2026 audit: the defective COLDCARD generator passes FIPS CRNGT, SP 800-90B RCT/APT, SP 800-22, and COLDCARD's `assert len(set(seed)) > 4`.

**Engineering consequence:** Statistical tests are a *sanity check against obvious hardware degradation*; they are **never** proof of entropy provenance or unpredictability.

---

## 6. Air-Gapped Systems and HSMs: What They Protect and What They Cannot

Physical isolation (air gaps) and dedicated cryptographic hardware (hardware wallets and enterprise HSMs) defend against **extraction attacks** — preventing remote malware, network adversaries, or host-OS compromise from reading private keys out of memory or storage.

They **cannot** defend against **weak key generation**:
- Public-key cryptography inherently publishes a mathematical commitment to the private key (an X.509 certificate, SSH public key, TLS handshake signature, or Bitcoin address/xpub).
- That public artifact allows any offline adversary to verify candidate private keys without interacting with the air-gapped device or HSM.
- If the private key was drawn from a small or predictable distribution, the air gap is completely bypassed — the secret was never protected by isolation, because the attacker never needed to cross the air gap to obtain it.

Enterprise HSMs (FIPS 140-3 validated modules) mitigate this risk through certified SP 800-90B/90C DRBG pipelines, mandatory power-on self-tests (POST), conditional cryptographic self-tests, and strict fail-closed error states — yet even in HSM-backed architectures, application-layer misconfiguration (such as accidentally falling back to a software JCA provider when the PKCS#11 provider fails to load) can reintroduce the exact same failure mode if not explicitly prevented by fail-closed code and integration verification.
