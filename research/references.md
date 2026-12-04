# Primary Sources and Authoritative References

## 1. 2026 COLDCARD Incident Primary Sources

1. **Coinkite**, *Our COLDCARD seed-generation postmortem is now public*, Coinkite Blog, November 24, 2026.  
   `https://blog.coinkite.com/coldcard-postmortem-published/`
2. **Coinkite**, *COLDCARD Seed-Generation Incident Postmortem* (Public Incident Report, 18 pp., snapshot November 23, 2026).  
   `https://blog.coinkite.com/reports/coldcard-seed-generation-incident-postmortem-2026-11-23.pdf`
3. **Coinkite**, *Technical Deep Dive into the Entropy Issue*, Coinkite Blog, published July 30, 2026 (updated August 14, 2026).  
   `https://blog.coinkite.com/entropy-technical-backgrounder/`
4. **Keylabs**, *COLDCARD Seed Generation Review*, Version 1.0, October 15, 2026 (independent source and signed-binary disassembly audit).  
   `https://blog.coinkite.com/reports/coldcard-seed-generation-review-keylabs-2026-10-15.pdf`
5. **Block Bitcoin Engineering and Security**, *Predictable RNG Fallback and 32-Bit Reseed in COLDCARD Firmware*, Block Engineering Blog, July 30, 2026.  
   `https://engineering.block.xyz/blog/predictable-rng-fallback-and-32-bit-reseed-in-coldcard-firmware`

## 2. Public Firmware and Upstream Source Artifacts

6. **Coldcard Firmware**, Commit `b18723dddb6d751c39978e4364b56b2414f68b47` (*"First pass w/ libNgU"*, March 1, 2021).  
   `https://github.com/Coldcard/firmware/commit/b18723dddb6d751c39978e4364b56b2414f68b47`
7. **libNgU (`switck/libngu`)**, `ngu/random.c` lines 22–31 (pre-fix `#ifndef MICROPY_HW_ENABLE_RNG` guard and `my_yasmarang()` / `random_reseed()`).  
   `https://github.com/switck/libngu/blob/cf1988aa54969a7d2dcef261ee664a41a7013262/ngu/random.c#L22-L31`
8. **MicroPython**, `ports/stm32/rng.c` and upstream commit `f68e722005` (May 2018 addition of `pyb_rng_yasmarang()` fallback under `#if MICROPY_HW_ENABLE_RNG`).  
   `https://github.com/micropython/micropython/commit/f68e722005`

## 3. Cryptographic Standards and Documentation

9. **NIST SP 800-90A Rev. 1**, *Recommendation for Random Number Generation Using Deterministic Random Bit Generators*, E. Barker and J. Kelsey, June 2015.  
   `https://csrc.nist.gov/pubs/sp/800/90/a/r1/final`
10. **NIST SP 800-90B**, *Recommendation for the Entropy Sources Used for Random Bit Generation*, M. S. Turan, E. Barker, J. Kelsey, K. A. McKay, M. L. Baish, and M. Boyle, January 2018.  
    `https://csrc.nist.gov/pubs/sp/800/90/b/final`
11. **NIST SP 800-90C**, *Recommendation for Random Bit Generator (RBG) Constructions*, E. Barker, J. Kelsey, K. A. McKay, and M. S. Turan, September 2025.  
    `https://csrc.nist.gov/pubs/sp/800/90/c/final`
12. **NIST SP 800-22 Rev. 1a**, *A Statistical Test Suite for Random and Pseudorandom Number Generators for Cryptographic Applications*, A. Rukhin et al., April 2010.  
    `https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final`
13. **RFC 4086**, *Randomness Requirements for Security*, D. Eastlake 3rd, J. Schiller, and S. Crocker, IETF Best Current Practice (BCP 106), June 2005.  
    `https://www.rfc-editor.org/rfc/rfc4086`
14. **Oracle JDK 21 Documentation**, `java.util.Random` (48-bit linear congruential generator specification).  
    `https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html`
15. **Oracle JDK 21 Documentation**, `java.security.SecureRandom` and Java Cryptography Architecture (JCA) Standard Algorithm Name Documentation.  
    `https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/SecureRandom.html`
16. **NIST IR 8547**, *Transition to Post-Quantum Cryptography Standards*, October 27, 2026.  
    `https://csrc.nist.gov/pubs/ir/8547/final`
17. **NIST FIPS 203**, *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, August 2024.  
    `https://csrc.nist.gov/pubs/fips/203/final`
18. **NIST FIPS 204**, *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, August 2024.  
    `https://csrc.nist.gov/pubs/fips/204/final`

## 4. Historical Context on Entropy Failures

19. **N. Heninger, Z. Durumeric, E. Wustrow, and J. A. Halderman**, *Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices*, Proceedings of the 21st USENIX Security Symposium, 2012.  
    `https://factorable.net/paper.html`
20. **Debian Security Advisory DSA-1571-1 (CVE-2008-0166)**, *Predictable random number generator in OpenSSL*, May 2008.  
    `https://www.debian.org/security/2008/dsa-1571`
