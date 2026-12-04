package dev.levent.entropy.runner;

import dev.levent.entropy.common.EnvironmentInfo;
import dev.levent.entropy.common.JsonWriter;
import dev.levent.entropy.expa.KeyLengthVsSecurityExperiment;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.DomainBenchmark;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.TrialRecord;
import dev.levent.entropy.expc.HashingDoesNotAddEntropyExperiment;
import dev.levent.entropy.expd.SilentFallbackExperiment;
import dev.levent.entropy.expe.StatisticalIndistinguishabilityExperiment;
import dev.levent.entropy.expe.StatisticalIndistinguishabilityExperiment.StreamStats;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Executes Experiments A through E with warm-up and repeated runs, and writes
 * machine-readable JSON and CSV outputs into the results directory.
 */
public final class ExperimentRunner {

    private ExperimentRunner() {
    }

    public static void main(String[] args) throws IOException {
        Path resultsDir = (args.length > 0) ? Path.of(args[0]) : Path.of("results");
        Files.createDirectories(resultsDir);

        Map<String, Object> env = EnvironmentInfo.capture();
        writeFile(resultsDir.resolve("environment.json"), JsonWriter.toPrettyJson(env));

        System.out.println("=== The Forgotten Entropy: Reproducible Java 21 Security Experiments ===");
        System.out.printf("Java %s (%s) on %s %s (%s), %s CPUs%n",
                env.get("javaRuntimeVersion"),
                env.get("javaVendor"),
                env.get("osName"),
                env.get("osVersion"),
                env.get("osArch"),
                env.get("availableProcessors"));
        System.out.printf("Default SecureRandom: %s / %s%n%n",
                env.get("secureRandomDefaultAlgorithm"),
                env.get("secureRandomDefaultProvider"));

        // Experiment A
        KeyLengthVsSecurityExperiment expA = new KeyLengthVsSecurityExperiment();
        KeyLengthVsSecurityExperiment.Result resultA = expA.run(10, 30);
        writeFile(resultsDir.resolve("experiment-a-key-length.json"), JsonWriter.toPrettyJson(resultA.toMap()));
        System.out.printf(Locale.ROOT,
                "[Experiment A] 256-bit keys: Random state=48 bits, 64-bit seed collision=%s, "
                        + "state recovery %d/%d exact matches, median=%.3f ms (median %d candidates)%n",
                resultA.highBitSeedCollisionConfirmed(),
                resultA.recoveryMatches(),
                resultA.measuredRuns(),
                resultA.stateRecoveryTiming().medianMs(),
                resultA.medianCandidatesEvaluated());

        // Experiment B
        OfflineSeedRecoveryExperiment expB = new OfflineSeedRecoveryExperiment();
        int[] domainBits = new int[]{16, 18, 20};
        List<DomainBenchmark> resultB = expB.runSuite(domainBits, 3, 15);
        Map<String, Object> mapB = new LinkedHashMap<>();
        mapB.put("experiment", "B");
        mapB.put("title", "Controlled offline attack against weak entropy");
        mapB.put("scopeNote", "Strictly synthetic bounded laboratory domains; illustrative measurements only, not extrapolated to real wallets.");
        List<Map<String, Object>> benchMaps = new ArrayList<>();
        for (DomainBenchmark b : resultB) {
            benchMaps.add(b.toMap());
            System.out.printf(Locale.ROOT,
                    "[Experiment B] Domain 2^%d (%d): %d/%d recovered, median candidates=%.0f, "
                            + "median=%.2f ms (min=%.2f, p95=%.2f, max=%.2f, rate=%.0f cand/s)%n",
                    b.domainBits(), b.domainSize(),
                    b.successfulRecoveries(), b.measuredRuns(),
                    b.medianCandidatesEvaluated(),
                    b.timingMs().medianMs(), b.timingMs().minMs(), b.timingMs().p95Ms(), b.timingMs().maxMs(),
                    b.medianCandidatesPerSecond());
        }
        mapB.put("benchmarks", benchMaps);
        writeFile(resultsDir.resolve("experiment-b-offline-recovery.json"), JsonWriter.toPrettyJson(mapB));
        writeExperimentBCsv(resultsDir.resolve("experiment-b-offline-recovery.csv"), resultB);

        // Experiment C
        HashingDoesNotAddEntropyExperiment expC = new HashingDoesNotAddEntropyExperiment();
        HashingDoesNotAddEntropyExperiment.Result resultC = expC.run(16, 3, 15);
        writeFile(resultsDir.resolve("experiment-c-hashing-entropy.json"), JsonWriter.toPrettyJson(resultC.toMap()));
        System.out.printf(Locale.ROOT,
                "[Experiment C] Domain 2^%d (%d) -> distinct SHA-256=%d, SHA-256d=%d, "
                        + "1-bit avalanche=%.2f/256 bits (%.2f%%), SHA-256 median recovery=%.2f ms, "
                        + "SHA-256d median recovery=%.2f ms%n",
                resultC.inputDomainBits(),
                resultC.inputDomainSize(),
                resultC.distinctSha256Outputs(),
                resultC.distinctSha256dOutputs(),
                resultC.meanSingleBitAvalancheBits(),
                resultC.meanSingleBitAvalancheRatio() * 100.0,
                resultC.sha256RecoveryTimingMs().medianMs(),
                resultC.sha256dRecoveryTimingMs().medianMs());

        // Experiment D
        SilentFallbackExperiment expD = new SilentFallbackExperiment();
        Map<String, Object> resultD = expD.run();
        writeFile(resultsDir.resolve("experiment-d-silent-fallback.json"), JsonWriter.toPrettyJson(resultD));
        @SuppressWarnings("unchecked")
        Map<String, Object> vulnD = (Map<String, Object>) resultD.get("vulnerableMisconfiguredPath");
        @SuppressWarnings("unchecked")
        Map<String, Object> hardD = (Map<String, Object>) resultD.get("failClosedHardenedPath");
        System.out.printf(Locale.ROOT,
                "[Experiment D] Misconfigured resolved=%s (AES-GCM passed=%s, deterministic=%s); "
                        + "fail-closed rejected disabled=%s, rejected missing provider=%s%n",
                vulnD.get("resolvedImplementation"),
                vulnD.get("functionalCheck_aes256GcmRoundTripPassed"),
                vulnD.get("securityCheck_deterministicKeyReproducedAcrossInstances"),
                hardD.get("rejectedDisabledFlagZero"),
                hardD.get("rejectedUnavailableProvider"));

        // Experiment E
        StatisticalIndistinguishabilityExperiment expE = new StatisticalIndistinguishabilityExperiment();
        List<StreamStats> resultE = expE.run(StatisticalIndistinguishabilityExperiment.DEFAULT_SAMPLE_BYTES);
        Map<String, Object> mapE = new LinkedHashMap<>();
        mapE.put("experiment", "E");
        mapE.put("title", "Random-looking does not mean unpredictable");
        mapE.put("sampleBytesPerGenerator", StatisticalIndistinguishabilityExperiment.DEFAULT_SAMPLE_BYTES);
        mapE.put("disclaimer", "Illustrative descriptive statistics only; not a randomness certification suite.");
        List<Map<String, Object>> statMaps = new ArrayList<>();
        for (StreamStats s : resultE) {
            statMaps.add(s.toMap());
            System.out.printf(Locale.ROOT,
                    "[Experiment E] %-26s | unpredictable=%-5s | H=%.6f bits/B | ones=%.6f | chi2=%.2f (p~%.3f) | distinct>4: %d/%d%n",
                    s.generatorId(),
                    s.cryptographicallyUnpredictable(),
                    s.empiricalShannonEntropyBitsPerByte(),
                    s.onesRatio(),
                    s.chiSquaredDf255(),
                    s.approxChiSquaredPValue(),
                    s.blocksPassingDistinctBytesGt4(),
                    s.blocksChecked32Bytes());
        }
        mapE.put("generators", statMaps);
        writeFile(resultsDir.resolve("experiment-e-statistical-checks.json"), JsonWriter.toPrettyJson(mapE));
        writeExperimentECsv(resultsDir.resolve("experiment-e-byte-frequencies.csv"), resultE);

        // Combined summary
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("environment", env);
        summary.put("experimentA", resultA.toMap());
        summary.put("experimentB", mapB);
        summary.put("experimentC", resultC.toMap());
        summary.put("experimentD", resultD);
        summary.put("experimentE", mapE);
        writeFile(resultsDir.resolve("summary.json"), JsonWriter.toPrettyJson(summary));

        System.out.println("\nResults written to: " + resultsDir.toAbsolutePath());
    }

    private static void writeExperimentBCsv(Path path, List<DomainBenchmark> benchmarks) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("domain_bits,domain_size,trial_index,target_seed_position,candidates_evaluated,elapsed_ms,exact_secret_matched\n");
        for (DomainBenchmark b : benchmarks) {
            for (TrialRecord t : b.trials()) {
                sb.append(String.format(Locale.ROOT, "%d,%d,%d,%d,%d,%.4f,%s%n",
                        t.domainBits(),
                        t.domainSize(),
                        t.trialIndex(),
                        t.targetSeedPosition(),
                        t.candidatesEvaluated(),
                        t.elapsedMs(),
                        t.exactSecretMatched()));
            }
        }
        writeFile(path, sb.toString());
    }

    private static void writeExperimentECsv(Path path, List<StreamStats> statsList) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("byte_value");
        for (StreamStats s : statsList) {
            sb.append(',').append(s.generatorId());
        }
        sb.append('\n');
        for (int b = 0; b < 256; b++) {
            sb.append(b);
            for (StreamStats s : statsList) {
                sb.append(',').append(s.byteHistogram()[b]);
            }
            sb.append('\n');
        }
        writeFile(path, sb.toString());
    }

    private static void writeFile(Path path, String content) throws IOException {
        Files.writeString(path, content, StandardCharsets.UTF_8);
    }
}
