package dev.levent.entropy.expb;

import dev.levent.entropy.common.ExperimentUtil;
import dev.levent.entropy.common.ExperimentUtil.TimingSummary;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Experiment B — Controlled offline attack against weak entropy.
 *
 * Strictly synthetic, offline laboratory simulation:
 * - No cryptocurrency derivation, no real addresses, no device-specific recovery.
 * - Demonstrates architectural separation between an isolated key-generating system
 *   ("air-gapped") and an offline observer that receives ONLY a public one-way verification tag.
 */
public final class OfflineSeedRecoveryExperiment {

    private static final byte[] KEY_DOMAIN_PREFIX = "LAB-SYNTHETIC-KEY-V1:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TAG_DOMAIN_PREFIX = "LAB-PUBLIC-TAG-V1:".getBytes(StandardCharsets.UTF_8);

    /**
     * Publicly visible verification artifact published by the isolated generator.
     * Contains no seed or secret key material.
     */
    public record PublicVerificationArtifact(byte[] publicTag, int seedDomainSize) {
        public PublicVerificationArtifact {
            publicTag = Arrays.copyOf(publicTag, publicTag.length);
        }

        public byte[] publicTagCopy() {
            return Arrays.copyOf(publicTag, publicTag.length);
        }
    }

    /**
     * Isolated key-generating system. Holds the synthetic seed and derived 256-bit secret internally
     * and never exposes either value to the observer.
     */
    public static final class AirGappedKeyGenerator {
        private final int syntheticWeakSeed;
        private final int seedDomainSize;
        private final byte[] syntheticSecretKey;
        private final byte[] publicVerificationTag;

        public AirGappedKeyGenerator(int syntheticWeakSeed, int seedDomainSize) {
            if (seedDomainSize <= 0 || syntheticWeakSeed < 0 || syntheticWeakSeed >= seedDomainSize) {
                throw new IllegalArgumentException("Synthetic seed must lie within [0, seedDomainSize)");
            }
            this.syntheticWeakSeed = syntheticWeakSeed;
            this.seedDomainSize = seedDomainSize;
            MessageDigest sha256 = newSha256();
            this.syntheticSecretKey = deriveSyntheticSecret(sha256, syntheticWeakSeed);
            this.publicVerificationTag = derivePublicVerificationTag(sha256, this.syntheticSecretKey);
        }

        /** Exports only the public verification artifact; secret material stays inside. */
        public PublicVerificationArtifact exportPublicArtifact() {
            return new PublicVerificationArtifact(publicVerificationTag, seedDomainSize);
        }

        /** Verification helper used only by the test harness to confirm exact recovery. */
        public boolean matchesInternalSecret(byte[] candidateSecretKey) {
            return MessageDigest.isEqual(this.syntheticSecretKey, candidateSecretKey);
        }

        public int internalSeedBitsCeiling() {
            return 32 - Integer.numberOfLeadingZeros(seedDomainSize - 1);
        }
    }

    public record RecoveryAttempt(
            boolean recovered,
            int recoveredSeed,
            byte[] recoveredSecretKey,
            long candidatesEvaluated,
            long elapsedNanos
    ) {
    }

    /**
     * Offline observer. Receives only the public verification artifact and searches the
     * bounded synthetic seed domain without any interaction with the generator.
     */
    public static final class OfflineObserver {

        public RecoveryAttempt recoverOffline(PublicVerificationArtifact artifact) {
            byte[] targetTag = artifact.publicTagCopy();
            int domainSize = artifact.seedDomainSize();
            MessageDigest sha256 = newSha256();
            ByteBuffer seedBuf = ByteBuffer.allocate(4);

            long startNanos = System.nanoTime();
            long evaluated = 0;

            for (int candidateSeed = 0; candidateSeed < domainSize; candidateSeed++) {
                evaluated++;
                seedBuf.clear();
                seedBuf.putInt(candidateSeed);

                sha256.reset();
                sha256.update(KEY_DOMAIN_PREFIX);
                sha256.update(seedBuf.array());
                byte[] candidateSecret = sha256.digest();

                sha256.reset();
                sha256.update(TAG_DOMAIN_PREFIX);
                sha256.update(candidateSecret);
                byte[] candidateTag = sha256.digest();

                if (Arrays.equals(candidateTag, targetTag)) {
                    long elapsedNanos = System.nanoTime() - startNanos;
                    return new RecoveryAttempt(true, candidateSeed, candidateSecret, evaluated, elapsedNanos);
                }
            }

            long elapsedNanos = System.nanoTime() - startNanos;
            return new RecoveryAttempt(false, -1, new byte[0], evaluated, elapsedNanos);
        }
    }

    public record DomainBenchmark(
            int domainBits,
            int domainSize,
            int warmupRuns,
            int measuredRuns,
            int successfulRecoveries,
            double medianCandidatesEvaluated,
            double meanCandidatesEvaluated,
            TimingSummary timingMs,
            double medianCandidatesPerSecond,
            List<TrialRecord> trials
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("domainBits", domainBits);
            m.put("domainSize", domainSize);
            m.put("warmupRuns", warmupRuns);
            m.put("measuredRuns", measuredRuns);
            m.put("successfulRecoveries", successfulRecoveries);
            m.put("medianCandidatesEvaluated", medianCandidatesEvaluated);
            m.put("meanCandidatesEvaluated", meanCandidatesEvaluated);
            m.put("medianCandidatesPerSecond", medianCandidatesPerSecond);
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("runs", timingMs.runs());
            t.put("minMs", timingMs.minMs());
            t.put("medianMs", timingMs.medianMs());
            t.put("meanMs", timingMs.meanMs());
            t.put("p95Ms", timingMs.p95Ms());
            t.put("maxMs", timingMs.maxMs());
            t.put("stdDevMs", timingMs.stdDevMs());
            m.put("timingMs", t);
            return m;
        }
    }

    public record TrialRecord(
            int domainBits,
            int domainSize,
            int trialIndex,
            int targetSeedPosition,
            long candidatesEvaluated,
            double elapsedMs,
            boolean exactSecretMatched
    ) {
    }

    public List<DomainBenchmark> runSuite(int[] domainBitSizes, int warmupRuns, int measuredRuns) {
        OfflineObserver observer = new OfflineObserver();
        List<DomainBenchmark> benchmarks = new ArrayList<>();

        for (int bits : domainBitSizes) {
            int domainSize = 1 << bits;

            // Warmup runs across mid-domain targets so JIT compiles the hot loop
            for (int w = 0; w < warmupRuns; w++) {
                int warmupSeed = (int) (((long) domainSize * (w + 1)) / (warmupRuns + 1));
                AirGappedKeyGenerator gen = new AirGappedKeyGenerator(warmupSeed, domainSize);
                observer.recoverOffline(gen.exportPublicArtifact());
            }

            long[] nanos = new long[measuredRuns];
            long[] candidates = new long[measuredRuns];
            List<TrialRecord> trials = new ArrayList<>();
            int successes = 0;

            // Deterministically spread synthetic targets across [10%, 90%] of the domain
            // so median reflects ~50% domain search and variability reflects realistic position spread.
            for (int i = 0; i < measuredRuns; i++) {
                double fraction = (measuredRuns == 1)
                        ? 0.5
                        : 0.10 + (0.80 * i) / (measuredRuns - 1);
                int targetSeed = Math.min(domainSize - 1, Math.max(0, (int) Math.round(fraction * (domainSize - 1))));

                AirGappedKeyGenerator generator = new AirGappedKeyGenerator(targetSeed, domainSize);
                PublicVerificationArtifact artifact = generator.exportPublicArtifact();
                RecoveryAttempt attempt = observer.recoverOffline(artifact);

                boolean verified = attempt.recovered() && generator.matchesInternalSecret(attempt.recoveredSecretKey());
                if (verified) {
                    successes++;
                }

                nanos[i] = attempt.elapsedNanos();
                candidates[i] = attempt.candidatesEvaluated();
                trials.add(new TrialRecord(
                        bits,
                        domainSize,
                        i + 1,
                        targetSeed,
                        attempt.candidatesEvaluated(),
                        attempt.elapsedNanos() / 1_000_000.0,
                        verified
                ));
            }

            long[] sortedCandidates = Arrays.copyOf(candidates, candidates.length);
            Arrays.sort(sortedCandidates);
            double medianCandidates = (sortedCandidates.length % 2 == 1)
                    ? sortedCandidates[sortedCandidates.length / 2]
                    : (sortedCandidates[sortedCandidates.length / 2 - 1] + sortedCandidates[sortedCandidates.length / 2]) / 2.0;
            double meanCandidates = Arrays.stream(candidates).average().orElse(0.0);

            TimingSummary summary = ExperimentUtil.summarizeNanos(nanos);
            double[] rates = new double[measuredRuns];
            for (int i = 0; i < measuredRuns; i++) {
                rates[i] = candidates[i] / (nanos[i] / 1_000_000_000.0);
            }
            Arrays.sort(rates);
            double medianRate = (rates.length % 2 == 1)
                    ? rates[rates.length / 2]
                    : (rates[rates.length / 2 - 1] + rates[rates.length / 2]) / 2.0;

            benchmarks.add(new DomainBenchmark(
                    bits,
                    domainSize,
                    warmupRuns,
                    measuredRuns,
                    successes,
                    medianCandidates,
                    meanCandidates,
                    summary,
                    medianRate,
                    trials
            ));
        }

        return benchmarks;
    }

    static byte[] deriveSyntheticSecret(MessageDigest sha256, int seed) {
        sha256.reset();
        sha256.update(KEY_DOMAIN_PREFIX);
        sha256.update(ByteBuffer.allocate(4).putInt(seed).array());
        return sha256.digest();
    }

    static byte[] derivePublicVerificationTag(MessageDigest sha256, byte[] secretKey) {
        sha256.reset();
        sha256.update(TAG_DOMAIN_PREFIX);
        sha256.update(secretKey);
        return sha256.digest();
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be supported by the JVM", e);
        }
    }
}
