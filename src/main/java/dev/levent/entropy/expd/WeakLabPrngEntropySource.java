package dev.levent.entropy.expd;

import java.util.Random;

/**
 * Deliberately insecure laboratory PRNG implementation used ONLY to demonstrate
 * silent fallback and provenance-verification tests in Experiment D.
 *
 * Seeded from a small, predictable synthetic seed; never suitable for real secrets.
 */
public final class WeakLabPrngEntropySource implements EntropySource {

    private final Random prng;
    private final long syntheticSeed;

    public WeakLabPrngEntropySource(long syntheticSeed) {
        this.syntheticSeed = syntheticSeed;
        this.prng = new Random(syntheticSeed);
    }

    @Override
    public byte[] nextBytes(int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("Requested byte length must be positive");
        }
        byte[] out = new byte[length];
        prng.nextBytes(out);
        return out;
    }

    @Override
    public EntropyProvenance provenance() {
        return new EntropyProvenance(
                getClass().getName(),
                "LabSyntheticFallback",
                "java.util.Random-LCG48(seed=0x" + Long.toHexString(syntheticSeed) + ")",
                EntropyProvenance.SourceKind.SYNTHETIC_LAB_PRNG,
                false
        );
    }
}
