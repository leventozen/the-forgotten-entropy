# Security Policy & Responsible-Use Boundaries

## Purpose and Scope

This repository is an independent educational and security-engineering research project. Its purpose is to examine why cryptographic key-generation systems fail when entropy provenance breaks down, and to demonstrate those principles using self-contained, offline Java 21 laboratory experiments on synthetic data.

## Responsible-Use Boundaries

- **Strictly synthetic laboratory scope:** All code in this repository operates exclusively on synthetic, artificially bounded test domains and deliberately weakened laboratory configurations.
- **No exploit material:** This repository does **not** contain wallet-recovery tools, BIP-39/BIP-32/secp256k1 key-derivation pipelines, blockchain address scanners, device-specific firmware reconstruction code, or distributed cracking utilities.
- **Not for production cryptography:** Classes such as `WeakLabPrngEntropySource` and `EntropySourceFactory.createVulnerable(...)` are deliberately insecure educational fixtures and must never be copied into production software.

## Reporting Issues in This Repository

If you find a factual error, broken citation, methodological flaw, or security defect in this research repository, please open a GitHub issue or submit a pull request with primary-source references or a minimal reproduction.

For real-world COLDCARD firmware or wallet security disclosures, follow the vendor's published reporting process at `security@coinkite.com` and official advisories at `https://coldcard.com/security/status`.
