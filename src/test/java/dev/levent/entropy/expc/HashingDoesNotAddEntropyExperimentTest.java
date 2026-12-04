package dev.levent.entropy.expc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HashingDoesNotAddEntropyExperimentTest {

    @Test
    @DisplayName("SHA-256 and SHA-256d achieve ~50% diffusion yet cannot expand cardinality beyond input domain size")
    void hashingPreservesCardinalityCeilingAndRemainsRecoverable() {
        HashingDoesNotAddEntropyExperiment exp = new HashingDoesNotAddEntropyExperiment();
        HashingDoesNotAddEntropyExperiment.Result result = exp.run(12, 1, 5); // 2^12 = 4,096 for fast test

        assertEquals(4_096, result.inputDomainSize());
        assertEquals(256, result.outputBits());
        assertTrue(result.distinctSha256Outputs() <= result.inputDomainSize());
        assertTrue(result.distinctSha256dOutputs() <= result.inputDomainSize());

        // Diffusion check: single-bit input flip changes close to half of the 256 output bits
        assertTrue(result.meanSingleBitAvalancheRatio() > 0.45 && result.meanSingleBitAvalancheRatio() < 0.55,
                "Expected near-50% avalanche ratio, got " + result.meanSingleBitAvalancheRatio());

        // All synthetic targets are recovered by searching the input domain
        assertEquals(5, result.sha256RecoveriesSucceeded());
        assertEquals(5, result.sha256dRecoveriesSucceeded());

        // Mixing independent SecureRandom entropy escapes the weak input domain
        assertTrue(result.independentEntropyMixingPreventsDomainMatch());
    }
}
