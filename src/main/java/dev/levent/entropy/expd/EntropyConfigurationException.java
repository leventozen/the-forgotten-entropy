package dev.levent.entropy.expd;

/**
 * Thrown when an approved cryptographic entropy provider is disabled, misconfigured,
 * or unavailable under fail-closed policy.
 */
public final class EntropyConfigurationException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public EntropyConfigurationException(String message) {
        super(message);
    }

    public EntropyConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
