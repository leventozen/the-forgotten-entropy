package dev.levent.entropy.expd;

/**
 * Metadata describing the concrete entropy backend actually bound at runtime.
 */
public record EntropyProvenance(
        String implementationClass,
        String providerName,
        String algorithm,
        SourceKind kind,
        boolean approvedForKeyGeneration
) {
    public enum SourceKind {
        OS_OR_JCA_CSPRNG,
        SYNTHETIC_LAB_PRNG
    }
}
