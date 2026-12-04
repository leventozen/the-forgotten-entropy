package dev.levent.entropy.expd;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Small key-generation and symmetric encryption service used in Experiment D.
 * Supports optional fail-closed provenance enforcement at construction and generation time.
 */
public final class KeyGenerationService {

    public static final int AES_256_KEY_BYTES = 32;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final EntropySource entropySource;
    private final boolean enforceApprovedProvenance;

    public KeyGenerationService(EntropySource entropySource, boolean enforceApprovedProvenance) {
        if (entropySource == null) {
            throw new IllegalArgumentException("EntropySource must not be null");
        }
        if (enforceApprovedProvenance) {
            EntropySourceFactory.verifyApprovedProvenance(entropySource);
        }
        this.entropySource = entropySource;
        this.enforceApprovedProvenance = enforceApprovedProvenance;
    }

    public SecretKey generateAes256Key() {
        if (enforceApprovedProvenance) {
            EntropySourceFactory.verifyApprovedProvenance(entropySource);
        }
        byte[] raw = entropySource.nextBytes(AES_256_KEY_BYTES);
        return new SecretKeySpec(raw, "AES");
    }

    public EntropyProvenance activeProvenance() {
        return entropySource.provenance();
    }

    /**
     * Performs a real AES-256-GCM encrypt/decrypt round-trip using a generated key.
     * Demonstrates that downstream cryptographic operations succeed even when the
     * upstream key came from an insecure entropy source.
     */
    public boolean verifyAesGcmRoundTrip(SecretKey key, byte[] plaintext) throws GeneralSecurityException {
        byte[] iv = entropySource.nextBytes(GCM_IV_BYTES);
        Cipher encryptCipher = Cipher.getInstance("AES/GCM/NoPadding");
        encryptCipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ciphertext = encryptCipher.doFinal(plaintext);

        Cipher decryptCipher = Cipher.getInstance("AES/GCM/NoPadding");
        decryptCipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] decrypted = decryptCipher.doFinal(ciphertext);

        return Arrays.equals(plaintext, decrypted);
    }
}
