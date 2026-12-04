package dev.levent.entropy.expd;

import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;

/**
 * Approved CSPRNG entropy source backed by java.security.SecureRandom.
 */
public final class SecureRandomEntropySource implements EntropySource {

    private final SecureRandom secureRandom;

    public SecureRandomEntropySource() {
        this(new SecureRandom());
    }

    public SecureRandomEntropySource(SecureRandom secureRandom) {
        if (secureRandom == null) {
            throw new IllegalArgumentException("SecureRandom instance must not be null");
        }
        this.secureRandom = secureRandom;
    }

    public static SecureRandomEntropySource forAlgorithmAndProvider(String algorithm, String provider)
            throws NoSuchAlgorithmException, NoSuchProviderException {
        if (provider == null || provider.isBlank()) {
            return new SecureRandomEntropySource(SecureRandom.getInstance(algorithm));
        }
        return new SecureRandomEntropySource(SecureRandom.getInstance(algorithm, provider));
    }

    @Override
    public byte[] nextBytes(int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("Requested byte length must be positive");
        }
        byte[] bytes = new byte[length];
        secureRandom.nextBytes(bytes);
        return bytes;
    }

    @Override
    public EntropyProvenance provenance() {
        return new EntropyProvenance(
                getClass().getName(),
                secureRandom.getProvider().getName(),
                secureRandom.getAlgorithm(),
                EntropyProvenance.SourceKind.OS_OR_JCA_CSPRNG,
                true
        );
    }
}
