package dev.levent.entropy.expc;

import dev.levent.entropy.common.ExperimentUtil;
import dev.levent.entropy.common.ExperimentUtil.TimingSummary;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Experiment C — Hashing does not repair weak randomness.
 *
 * Demonstrates empirically that passing a restricted synthetic input domain through
 * SHA-256 or double SHA-256 (SHA256d):
 * 1. Produces 256-bit outputs with strong cryptographic diffusion (~50% bit flip on 1-bit input change).
 * 2. Preserves (and never increases) the cardinality of possible outputs: |H(S)| <= |S|.
 * 3. Leaves the effective search-space size bounded by |S| rather than 2^256.
 * 4. Contrasts pure deterministic hashing against mixing independent high-entropy material.
 */
public final class HashingDoesNotAddEntropyExperiment {

    public record Result(
            int inputDomainBits,
            int inputDomainSize,
            int outputBits,
            int distinctSha256Outputs,
            int distinctSha256dOutputs,
            double meanSingleBitAvalancheBits,
            double meanSingleBitAvalancheRatio,
            int recoveryRuns,
            int sha256RecoveriesSucceeded,
            int sha256dRecoveriesSucceeded,
            TimingSummary sha256RecoveryTimingMs,
            TimingSummary sha256dRecoveryTimingMs,
            boolean independentEntropyMixingPreventsDomainMatch
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("experiment", "C");
            m.put("title", "Hashing does not repair weak randomness");
            m.put("inputDomainBits", inputDomainBits);
            m.put("inputDomainSize", inputDomainSize);
            m.put("outputBits", outputBits);
            m.put("distinctSha256Outputs", distinctSha256Outputs);
            m.put("distinctSha256dOutputs", distinctSha256dOutputs);
            m.put("outputSpaceFractionExpression", "2^" + inputDomainBits + " / 2^256 = 2^-" + (outputBits - inputDomainBits));
            m.put("meanSingleBitAvalancheBits", meanSingleBitAvalancheBits);
            m.put("meanSingleBitAvalancheRatio", meanSingleBitAvalancheRatio);
            m.put("recoveryRuns", recoveryRuns);
            m.put("sha256RecoveriesSucceeded", sha256RecoveriesSucceeded);
            m.put("sha256dRecoveriesSucceeded", sha256dRecoveriesSucceeded);
            m.put("sha256RecoveryTimingMs", timingToMap(sha256RecoveryTimingMs));
            m.put("sha256dRecoveryTimingMs", timingToMap(sha256dRecoveryTimingMs));
            m.put("independentEntropyMixingPreventsDomainMatch", independentEntropyMixingPreventsDomainMatch);
            return m;
        }

        private static Map<String, Object> timingToMap(TimingSummary s) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("runs", s.runs());
            t.put("minMs", s.minMs());
            t.put("medianMs", s.medianMs());
            t.put("meanMs", s.meanMs());
            t.put("p95Ms", s.p95Ms());
            t.put("maxMs", s.maxMs());
            t.put("stdDevMs", s.stdDevMs());
            return t;
        }
    }

    public static byte[] sha256(MessageDigest md, int input) {
        md.reset();
        md.update(ByteBuffer.allocate(4).putInt(input).array());
        return md.digest();
    }

    public static byte[] sha256d(MessageDigest md, int input) {
        byte[] first = sha256(md, input);
        md.reset();
        return md.digest(first);
    }

    public static byte[] sha256WithIndependentEntropy(MessageDigest md, int weakInput, byte[] independentEntropy) {
        md.reset();
        md.update(ByteBuffer.allocate(4).putInt(weakInput).array());
        md.update(independentEntropy);
        return md.digest();
    }

    public Result run(int domainBits, int warmupRuns, int measuredRuns) {
        int domainSize = 1 << domainBits;
        MessageDigest md = newSha256();

        // 1. Measure distinct output counts across the full bounded synthetic domain
        Set<String> singleHashes = new HashSet<>(domainSize * 2);
        Set<String> doubleHashes = new HashSet<>(domainSize * 2);
        long totalHammingDistance = 0;
        int avalanchePairs = 0;

        for (int x = 0; x < domainSize; x++) {
            byte[] h1 = sha256(md, x);
            byte[] h2 = sha256d(md, x);
            singleHashes.add(ExperimentUtil.toHex(h1));
            doubleHashes.add(ExperimentUtil.toHex(h2));

            // Flip least-significant bit for even x to measure 1-bit avalanche diffusion
            if ((x & 1) == 0 && (x | 1) < domainSize) {
                byte[] h1Flipped = sha256(md, x | 1);
                totalHammingDistance += ExperimentUtil.hammingDistanceBits(h1, h1Flipped);
                avalanchePairs++;
            }
        }

        double meanAvalancheBits = (double) totalHammingDistance / avalanchePairs;
        double meanAvalancheRatio = meanAvalancheBits / 256.0;

        // 2. Warmup + measured offline preimage recovery over the bounded domain for SHA-256 and SHA-256d
        for (int w = 0; w < warmupRuns; w++) {
            int target = domainSize / 2;
            recoverFromSha256(md, sha256(md, target), domainSize);
            recoverFromSha256d(md, sha256d(md, target), domainSize);
        }

        long[] sha256Nanos = new long[measuredRuns];
        long[] sha256dNanos = new long[measuredRuns];
        int sha256Matches = 0;
        int sha256dMatches = 0;

        for (int i = 0; i < measuredRuns; i++) {
            double fraction = (measuredRuns == 1) ? 0.5 : 0.10 + (0.80 * i) / (measuredRuns - 1);
            int targetInput = Math.min(domainSize - 1, Math.max(0, (int) Math.round(fraction * (domainSize - 1))));

            byte[] targetHash1 = sha256(md, targetInput);
            long t0 = System.nanoTime();
            int found1 = recoverFromSha256(md, targetHash1, domainSize);
            sha256Nanos[i] = System.nanoTime() - t0;
            if (found1 == targetInput) {
                sha256Matches++;
            }

            byte[] targetHash2 = sha256d(md, targetInput);
            long t1 = System.nanoTime();
            int found2 = recoverFromSha256d(md, targetHash2, domainSize);
            sha256dNanos[i] = System.nanoTime() - t1;
            if (found2 == targetInput) {
                sha256dMatches++;
            }
        }

        // 3. Contrast: conditioning with additional independent entropy (32 bytes from SecureRandom)
        byte[] independentSecret = new byte[32];
        new SecureRandom().nextBytes(independentSecret);
        byte[] conditionedDigest = sha256WithIndependentEntropy(md, 42, independentSecret);
        boolean unrecoverableByWeakDomainSearch = !singleHashes.contains(ExperimentUtil.toHex(conditionedDigest));

        return new Result(
                domainBits,
                domainSize,
                256,
                singleHashes.size(),
                doubleHashes.size(),
                meanAvalancheBits,
                meanAvalancheRatio,
                measuredRuns,
                sha256Matches,
                sha256dMatches,
                ExperimentUtil.summarizeNanos(sha256Nanos),
                ExperimentUtil.summarizeNanos(sha256dNanos),
                unrecoverableByWeakDomainSearch
        );
    }

    public static int recoverFromSha256(MessageDigest md, byte[] targetDigest, int domainSize) {
        ByteBuffer buf = ByteBuffer.allocate(4);
        for (int x = 0; x < domainSize; x++) {
            buf.clear();
            buf.putInt(x);
            md.reset();
            byte[] candidate = md.digest(buf.array());
            if (Arrays.equals(candidate, targetDigest)) {
                return x;
            }
        }
        return -1;
    }

    public static int recoverFromSha256d(MessageDigest md, byte[] targetDigest, int domainSize) {
        ByteBuffer buf = ByteBuffer.allocate(4);
        for (int x = 0; x < domainSize; x++) {
            buf.clear();
            buf.putInt(x);
            md.reset();
            byte[] first = md.digest(buf.array());
            md.reset();
            byte[] second = md.digest(first);
            if (Arrays.equals(second, targetDigest)) {
                return x;
            }
        }
        return -1;
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be supported by the JVM", e);
        }
    }
}
