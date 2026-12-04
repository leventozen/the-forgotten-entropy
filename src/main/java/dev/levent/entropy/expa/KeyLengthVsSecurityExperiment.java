package dev.levent.entropy.expa;

import dev.levent.entropy.common.ExperimentUtil;
import dev.levent.entropy.common.ExperimentUtil.TimingSummary;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;

/**
 * Experiment A — Same key length, different security properties.
 *
 * Compares 256-bit (32-byte) outputs from java.util.Random and java.security.SecureRandom.
 * Demonstrates:
 * 1. Both produce 256-bit keys that appear structurally identical.
 * 2. java.util.Random has a documented 48-bit linear congruential generator (LCG) state:
 *    seed_{n+1} = (seed_n * 0x5DEECE66DL + 0xBL) & ((1L << 48) - 1).
 * 3. Distinct 64-bit seeds that share the low 48 bits collapse to identical 256-bit outputs.
 * 4. Observing two consecutive 32-bit nextInt() outputs exposes the full 48-bit internal state
 *    in at most 2^16 = 65,536 trials, allowing exact prediction of subsequent 256-bit keys.
 */
public final class KeyLengthVsSecurityExperiment {

    private static final long LCG_MULTIPLIER = 0x5DEECE66DL;
    private static final long LCG_ADDEND = 0xBL;
    private static final long LCG_MASK = (1L << 48) - 1;
    public static final int KEY_LENGTH_BYTES = 32;
    public static final int KEY_LENGTH_BITS = KEY_LENGTH_BYTES * 8;

    public record StateRecoveryTrial(
            long recoveredInternalState,
            int candidatesEvaluated,
            boolean nextKeyMatchedExactly,
            long elapsedNanos
    ) {
    }

    public record Result(
            int outputBits,
            int utilRandomInternalStateBits,
            String secureRandomAlgorithm,
            String secureRandomProvider,
            String sampleUtilRandomKeyHex,
            String sampleSecureRandomKeyHex,
            boolean highBitSeedCollisionConfirmed,
            long seedA,
            long seedB,
            int warmupRuns,
            int measuredRuns,
            int recoveryMatches,
            int medianCandidatesEvaluated,
            TimingSummary stateRecoveryTiming
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("experiment", "A");
            m.put("title", "Same key length, different security properties");
            m.put("outputBits", outputBits);
            m.put("utilRandomInternalStateBits", utilRandomInternalStateBits);
            m.put("utilRandomMaxDistinctStates", 1L << utilRandomInternalStateBits);
            m.put("secureRandomAlgorithm", secureRandomAlgorithm);
            m.put("secureRandomProvider", secureRandomProvider);
            m.put("secureRandomEntropyNote",
                    "Effective entropy of SecureRandom depends on the operating system entropy source and JCA provider; no fixed bit count is assumed.");
            m.put("sampleUtilRandomKeyHex", sampleUtilRandomKeyHex);
            m.put("sampleSecureRandomKeyHex", sampleSecureRandomKeyHex);
            m.put("highBitSeedCollisionConfirmed", highBitSeedCollisionConfirmed);
            m.put("collidingSeedA", seedA);
            m.put("collidingSeedB", seedB);
            m.put("stateRecoveryWarmupRuns", warmupRuns);
            m.put("stateRecoveryMeasuredRuns", measuredRuns);
            m.put("stateRecoveryExactKeyPredictionMatches", recoveryMatches);
            m.put("stateRecoveryMedianCandidatesEvaluated", medianCandidatesEvaluated);
            Map<String, Object> timing = new LinkedHashMap<>();
            timing.put("runs", stateRecoveryTiming.runs());
            timing.put("minMs", stateRecoveryTiming.minMs());
            timing.put("medianMs", stateRecoveryTiming.medianMs());
            timing.put("meanMs", stateRecoveryTiming.meanMs());
            timing.put("p95Ms", stateRecoveryTiming.p95Ms());
            timing.put("maxMs", stateRecoveryTiming.maxMs());
            timing.put("stdDevMs", stateRecoveryTiming.stdDevMs());
            m.put("stateRecoveryTimingMs", timing);
            return m;
        }
    }

    public byte[] generate256BitKeyWithUtilRandom(Random random) {
        byte[] key = new byte[KEY_LENGTH_BYTES];
        random.nextBytes(key);
        return key;
    }

    public byte[] generate256BitKeyWithSecureRandom(SecureRandom secureRandom) {
        byte[] key = new byte[KEY_LENGTH_BYTES];
        secureRandom.nextBytes(key);
        return key;
    }

    /**
     * Given two consecutive outputs of java.util.Random.nextInt(), recovers the exact 48-bit
     * internal LCG state after the second call by searching the 16 unrevealed low bits of the
     * first state transition.
     */
    public StateRecoveryTrial recoverStateAndPredictNextKey(long syntheticTargetSeed) {
        Random victim = new Random(syntheticTargetSeed);
        int observedFirst = victim.nextInt();
        int observedSecond = victim.nextInt();

        // The victim now generates a 256-bit key that the observer never sees directly.
        byte[] actualNextKey = generate256BitKeyWithUtilRandom(victim);

        long startNanos = System.nanoTime();
        long upper32 = Integer.toUnsignedLong(observedFirst) << 16;
        long recoveredStateAfterSecond = -1L;
        int candidates = 0;

        for (int low16 = 0; low16 < (1 << 16); low16++) {
            candidates++;
            long candidateStateAfterFirst = upper32 | low16;
            long candidateStateAfterSecond = (candidateStateAfterFirst * LCG_MULTIPLIER + LCG_ADDEND) & LCG_MASK;
            int predictedSecond = (int) (candidateStateAfterSecond >>> 16);
            if (predictedSecond == observedSecond) {
                recoveredStateAfterSecond = candidateStateAfterSecond;
                break;
            }
        }

        byte[] predictedNextKey = predictNextBytesFromInternalState(recoveredStateAfterSecond, KEY_LENGTH_BYTES);
        long elapsedNanos = System.nanoTime() - startNanos;
        boolean matched = recoveredStateAfterSecond != -1L && Arrays.equals(actualNextKey, predictedNextKey);

        return new StateRecoveryTrial(recoveredStateAfterSecond, candidates, matched, elapsedNanos);
    }

    /**
     * Replicates java.util.Random.nextBytes(byte[]) starting from a recovered 48-bit internal state.
     */
    public static byte[] predictNextBytesFromInternalState(long internalState, int length) {
        long state = internalState;
        byte[] out = new byte[length];
        int i = 0;
        while (i < length) {
            state = (state * LCG_MULTIPLIER + LCG_ADDEND) & LCG_MASK;
            int rnd = (int) (state >>> 16);
            for (int n = Math.min(length - i, 4); n-- > 0; rnd >>= 8) {
                out[i++] = (byte) rnd;
            }
        }
        return out;
    }

    public Result run(int warmupRuns, int measuredRuns) {
        // 1. Compare 256-bit keys from java.util.Random vs java.security.SecureRandom
        Random sampleWeak = new Random(0x2026_0000_0001L);
        SecureRandom secureRandom = new SecureRandom();
        byte[] weakKey = generate256BitKeyWithUtilRandom(sampleWeak);
        byte[] strongKey = generate256BitKeyWithSecureRandom(secureRandom);

        // 2. Demonstrate 48-bit seed masking: distinct 64-bit seeds with identical low 48 bits
        long seedA = 0x0000_1234_5678_9ABCL;
        long seedB = 0xDEAD_1234_5678_9ABCL; // Differs only in upper 16 bits
        byte[] keyFromA = generate256BitKeyWithUtilRandom(new Random(seedA));
        byte[] keyFromB = generate256BitKeyWithUtilRandom(new Random(seedB));
        boolean collisionConfirmed = (seedA != seedB) && Arrays.equals(keyFromA, keyFromB);

        // 3. Warmup + measured state recovery runs on synthetic seeds
        for (int i = 0; i < warmupRuns; i++) {
            recoverStateAndPredictNextKey(0x1000_0000L + i * 7919L);
        }

        long[] nanos = new long[measuredRuns];
        int[] candidateCounts = new int[measuredRuns];
        int matches = 0;
        for (int i = 0; i < measuredRuns; i++) {
            long syntheticSeed = 0x5A5A_0000_0000L + (i + 1L) * 1_047_29L;
            StateRecoveryTrial trial = recoverStateAndPredictNextKey(syntheticSeed);
            nanos[i] = trial.elapsedNanos();
            candidateCounts[i] = trial.candidatesEvaluated();
            if (trial.nextKeyMatchedExactly()) {
                matches++;
            }
        }
        Arrays.sort(candidateCounts);
        int medianCandidates = candidateCounts[candidateCounts.length / 2];

        return new Result(
                KEY_LENGTH_BITS,
                48,
                secureRandom.getAlgorithm(),
                secureRandom.getProvider().getName(),
                ExperimentUtil.toHex(weakKey),
                ExperimentUtil.toHex(strongKey),
                collisionConfirmed,
                seedA,
                seedB,
                warmupRuns,
                measuredRuns,
                matches,
                medianCandidates,
                ExperimentUtil.summarizeNanos(nanos)
        );
    }
}
