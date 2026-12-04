package dev.levent.entropy.expd;

/**
 * Abstraction for key-material randomness in the Experiment D key-generation service.
 */
public interface EntropySource {

    byte[] nextBytes(int length);

    EntropyProvenance provenance();
}
