package dev.levent.entropy.expd;

import java.security.GeneralSecurityException;

/**
 * Demonstrates the contrast between:
 * 1. A vulnerable configuration-driven factory that checks key presence rather than value
 *    and silently resolves to a non-cryptographic fallback when disabled or unavailable.
 * 2. A fail-closed factory that validates explicit configuration values, rejects unapproved
 *    backends, and refuses to fall back when the required secure provider is unavailable.
 *
 * NOTE: This Java factory is an architectural analogue illustrating the class of silent
 * configuration/binding failure; it is not a literal reproduction of C preprocessor or
 * embedded linker mechanics.
 */
public final class EntropySourceFactory {

    private static final long LAB_FALLBACK_SEED = 0x2026_0730L;

    private EntropySourceFactory() {
    }

    /**
     * Vulnerable factory:
     * - Guard checks key existence (containsKey) instead of parsed boolean value.
     * - Downstream selection checks whether the value is truthy ("true" / "1").
     * - Setting entropy.secure.enabled=0 passes the guard yet silently binds the weak lab PRNG.
     * - Also silently falls back on JCA provider lookup failures.
     */
    public static EntropySource createVulnerable(EntropyConfig config) {
        // Flawed guard: verifies only that the configuration key exists, not that it is enabled.
        if (!config.containsKey(EntropyConfig.KEY_SECURE_ENABLED)) {
            throw new EntropyConfigurationException("Missing required property: " + EntropyConfig.KEY_SECURE_ENABLED);
        }

        String rawFlag = config.get(EntropyConfig.KEY_SECURE_ENABLED);
        boolean enabled = "true".equalsIgnoreCase(rawFlag) || "1".equals(rawFlag);

        if (!enabled) {
            // Silent binding to the weak fallback: compiles cleanly, throws no error, returns 256-bit keys.
            return new WeakLabPrngEntropySource(LAB_FALLBACK_SEED);
        }

        String algorithm = config.get(EntropyConfig.KEY_PROVIDER_ALGORITHM);
        String provider = config.get(EntropyConfig.KEY_PROVIDER_NAME);
        if (algorithm == null || algorithm.isBlank()) {
            return new SecureRandomEntropySource();
        }
        try {
            return SecureRandomEntropySource.forAlgorithmAndProvider(algorithm, provider);
        } catch (GeneralSecurityException e) {
            // Silent fail-open fallback when a configured provider is unavailable.
            return new WeakLabPrngEntropySource(LAB_FALLBACK_SEED);
        }
    }

    /**
     * Corrected fail-closed factory:
     * - Explicitly validates the parsed value of entropy.secure.enabled.
     * - Rejects missing, "0", "false", or unrecognized values.
     * - Fails closed if the requested secure provider/algorithm is unavailable.
     * - Verifies runtime provenance before returning the source.
     */
    public static EntropySource createFailClosed(EntropyConfig config) {
        if (config == null) {
            throw new EntropyConfigurationException("EntropyConfig must not be null");
        }
        String rawFlag = config.get(EntropyConfig.KEY_SECURE_ENABLED);
        if (rawFlag == null || rawFlag.isBlank()) {
            throw new EntropyConfigurationException(
                    "Missing required property: " + EntropyConfig.KEY_SECURE_ENABLED);
        }
        String normalized = rawFlag.trim().toLowerCase();
        if (!normalized.equals("true") && !normalized.equals("1")) {
            throw new EntropyConfigurationException(
                    "Fail-closed rejection: " + EntropyConfig.KEY_SECURE_ENABLED
                            + " must be explicitly enabled ('true' or '1'), got '" + rawFlag + "'");
        }

        EntropySource source = resolveApprovedSecureRandom(config);
        verifyApprovedProvenance(source);
        return source;
    }

    private static EntropySource resolveApprovedSecureRandom(EntropyConfig config) {
        String algorithm = config.get(EntropyConfig.KEY_PROVIDER_ALGORITHM);
        String provider = config.get(EntropyConfig.KEY_PROVIDER_NAME);
        if (algorithm == null || algorithm.isBlank()) {
            return new SecureRandomEntropySource();
        }
        try {
            return SecureRandomEntropySource.forAlgorithmAndProvider(algorithm, provider);
        } catch (GeneralSecurityException e) {
            throw new EntropyConfigurationException(
                    "Fail-closed rejection: required SecureRandom algorithm='" + algorithm
                            + "', provider='" + provider + "' is unavailable",
                    e
            );
        }
    }

    public static void verifyApprovedProvenance(EntropySource source) {
        if (source == null) {
            throw new EntropyConfigurationException("EntropySource must not be null");
        }
        EntropyProvenance p = source.provenance();
        if (!p.approvedForKeyGeneration() || p.kind() != EntropyProvenance.SourceKind.OS_OR_JCA_CSPRNG) {
            throw new EntropyConfigurationException(
                    "Fail-closed rejection: unapproved entropy backend resolved ("
                            + p.implementationClass() + ", kind=" + p.kind() + ")");
        }
    }
}
