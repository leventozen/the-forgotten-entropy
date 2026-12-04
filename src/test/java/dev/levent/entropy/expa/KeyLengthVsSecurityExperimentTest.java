package dev.levent.entropy.expa;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

class KeyLengthVsSecurityExperimentTest {

    @Test
    @DisplayName("Both java.util.Random and SecureRandom produce 256-bit keys, yet Random masks seeds to 48 bits")
    void sameOutputLengthDifferentStateSpace() {
        KeyLengthVsSecurityExperiment exp = new KeyLengthVsSecurityExperiment();

        byte[] weakKey = exp.generate256BitKeyWithUtilRandom(new Random(0x112233445566L));
        byte[] strongKey = exp.generate256BitKeyWithSecureRandom(new SecureRandom());

        assertEquals(32, weakKey.length);
        assertEquals(32, strongKey.length);

        // Two distinct 64-bit seeds differing only in bits 48..63 produce identical 256-bit keys
        long seedA = 0x0000_CAFE_BABE_1234L;
        long seedB = 0xBEEF_CAFE_BABE_1234L;
        assertNotEquals(seedA, seedB);
        assertArrayEquals(
                exp.generate256BitKeyWithUtilRandom(new Random(seedA)),
                exp.generate256BitKeyWithUtilRandom(new Random(seedB))
        );
    }

    @Test
    @DisplayName("Two consecutive nextInt() calls expose java.util.Random's 48-bit state and predict the next 256-bit key")
    void recovers48BitStateAndPredictsNext256BitKey() {
        KeyLengthVsSecurityExperiment exp = new KeyLengthVsSecurityExperiment();

        for (long seed : new long[]{42L, 0x0A8CE26FL, 0x1234_5678_9ABCL}) {
            KeyLengthVsSecurityExperiment.StateRecoveryTrial trial = exp.recoverStateAndPredictNextKey(seed);
            assertTrue(trial.nextKeyMatchedExactly(), "Predicted 256-bit key must match victim key exactly");
            assertTrue(trial.candidatesEvaluated() >= 1 && trial.candidatesEvaluated() <= 65_536);
        }
    }
}
