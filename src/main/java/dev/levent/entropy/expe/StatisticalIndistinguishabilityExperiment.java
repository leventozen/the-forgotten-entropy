package dev.levent.entropy.expe;

import dev.levent.entropy.common.ExperimentUtil;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Experiment E — Random-looking does not mean unpredictable.
 *
 * Compares simple statistical properties across three 1,000,000-byte synthetic streams:
 * 1. java.security.SecureRandom (OS/JCA CSPRNG)
 * 2. java.util.Random with a fixed, public constant seed (0 bits of unknown entropy)
 * 3. SHA-256 counter-mode stream over a fixed, public 32-bit constant seed (0 bits of unknown entropy)
 *
 * Demonstrates why uniformity checks (bit balance, byte-frequency distribution, chi-squared,
 * empirical Shannon entropy, and distinct-byte checks) cannot establish cryptographic
 * unpredictability or entropy provenance.
 *
 * NOTE: These are illustrative statistical measurements, NOT a cryptographic randomness
 * certification suite (such as NIST SP 800-22 or NIST SP 800-90B).
 */
public final class StatisticalIndistinguishabilityExperiment {

    public static final int DEFAULT_SAMPLE_BYTES = 1_000_000;
    public static final int KEY_BLOCK_COUNT_CHECK = 10_000;
    private static final long FIXED_LAB_SEED = 0x0A8CE26FL;

    public record StreamStats(
            String generatorId,
            String description,
            boolean cryptographicallyUnpredictable,
            int sampleBytes,
            long totalBits,
            long onesCount,
            double onesRatio,
            double bitBalanceDeviationFromHalf,
            double empiricalShannonEntropyBitsPerByte,
            double chiSquaredDf255,
            double approxChiSquaredPValue,
            int minByteFrequency,
            int maxByteFrequency,
            double expectedByteFrequency,
            double byteFrequencyStdDev,
            double lag1SerialCorrelation,
            int blocksChecked32Bytes,
            int blocksPassingDistinctBytesGt4,
            double minDistinctBytesIn32ByteBlock,
            int[] byteHistogram
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("generatorId", generatorId);
            m.put("description", description);
            m.put("cryptographicallyUnpredictable", cryptographicallyUnpredictable);
            m.put("sampleBytes", sampleBytes);
            m.put("totalBits", totalBits);
            m.put("onesCount", onesCount);
            m.put("onesRatio", onesRatio);
            m.put("bitBalanceDeviationFromHalf", bitBalanceDeviationFromHalf);
            m.put("empiricalShannonEntropyBitsPerByte", empiricalShannonEntropyBitsPerByte);
            m.put("chiSquaredDf255", chiSquaredDf255);
            m.put("approxChiSquaredPValue", approxChiSquaredPValue);
            m.put("expectedByteFrequency", expectedByteFrequency);
            m.put("minByteFrequency", minByteFrequency);
            m.put("maxByteFrequency", maxByteFrequency);
            m.put("byteFrequencyStdDev", byteFrequencyStdDev);
            m.put("lag1SerialCorrelation", lag1SerialCorrelation);
            m.put("blocksChecked32Bytes", blocksChecked32Bytes);
            m.put("blocksPassingDistinctBytesGt4", blocksPassingDistinctBytesGt4);
            m.put("minDistinctBytesIn32ByteBlock", minDistinctBytesIn32ByteBlock);
            return m;
        }
    }

    public List<StreamStats> run(int sampleBytes) {
        List<StreamStats> results = new ArrayList<>();

        // 1. SecureRandom (OS/JCA CSPRNG)
        SecureRandom sr = new SecureRandom();
        byte[] secureBytes = new byte[sampleBytes];
        sr.nextBytes(secureBytes);
        results.add(analyze(
                "secure_random",
                "java.security.SecureRandom (" + sr.getAlgorithm() + " / " + sr.getProvider().getName() + ")",
                true,
                secureBytes
        ));

        // 2. java.util.Random with a fixed known seed (zero unknown entropy)
        Random fixedUtilRandom = new Random(FIXED_LAB_SEED);
        byte[] utilRandomBytes = new byte[sampleBytes];
        fixedUtilRandom.nextBytes(utilRandomBytes);
        results.add(analyze(
                "util_random_fixed_seed",
                "java.util.Random(0x0A8CE26FL) — deterministic 48-bit LCG with public constant seed",
                false,
                utilRandomBytes
        ));

        // 3. SHA-256 counter mode over a fixed known 32-bit seed (zero unknown entropy)
        byte[] shaCounterBytes = generateFixedSeedSha256CounterStream(FIXED_LAB_SEED, sampleBytes);
        results.add(analyze(
                "sha256_fixed_seed_counter",
                "SHA-256(0x0A8CE26FL || counter) — deterministic hashed stream with public constant seed",
                false,
                shaCounterBytes
        ));

        return results;
    }

    public static byte[] generateFixedSeedSha256CounterStream(long fixedSeed, int sampleBytes) {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be supported", e);
        }
        byte[] out = new byte[sampleBytes];
        ByteBuffer input = ByteBuffer.allocate(16);
        int offset = 0;
        long counter = 0;
        while (offset < sampleBytes) {
            input.clear();
            input.putLong(fixedSeed);
            input.putLong(counter++);
            md.reset();
            byte[] block = md.digest(input.array());
            int copyLen = Math.min(block.length, sampleBytes - offset);
            System.arraycopy(block, 0, out, offset, copyLen);
            offset += copyLen;
        }
        return out;
    }

    public static StreamStats analyze(String id, String description, boolean unpredictable, byte[] data) {
        int n = data.length;
        int[] freq = new int[256];
        long ones = 0;

        for (byte b : data) {
            int unsigned = b & 0xFF;
            freq[unsigned]++;
            ones += Integer.bitCount(unsigned);
        }

        long totalBits = (long) n * 8L;
        double onesRatio = (double) ones / totalBits;
        double expectedFreq = n / 256.0;

        double chiSquared = 0.0;
        double shannonEntropy = 0.0;
        int minFreq = Integer.MAX_VALUE;
        int maxFreq = Integer.MIN_VALUE;
        double freqVarSum = 0.0;

        for (int count : freq) {
            if (count < minFreq) minFreq = count;
            if (count > maxFreq) maxFreq = count;
            double diff = count - expectedFreq;
            chiSquared += (diff * diff) / expectedFreq;
            freqVarSum += diff * diff;
            if (count > 0) {
                double p = (double) count / n;
                shannonEntropy -= p * (Math.log(p) / Math.log(2.0));
            }
        }
        double freqStdDev = Math.sqrt(freqVarSum / 256.0);

        // Lag-1 serial correlation across consecutive unsigned byte values
        double meanByte = 0.0;
        for (byte b : data) {
            meanByte += (b & 0xFF);
        }
        meanByte /= n;

        double cov = 0.0;
        double var = 0.0;
        for (int i = 0; i < n; i++) {
            double x = (data[i] & 0xFF) - meanByte;
            var += x * x;
            if (i + 1 < n) {
                double y = (data[i + 1] & 0xFF) - meanByte;
                cov += x * y;
            }
        }
        double lag1Correlation = (var == 0.0) ? 0.0 : (cov / var);

        // Distinct-byte check over 32-byte slices (analogous to assert len(set(seed)) > 4)
        int blocksAvailable = Math.min(KEY_BLOCK_COUNT_CHECK, n / 32);
        int blocksPassing = 0;
        int minDistinct = Integer.MAX_VALUE;
        for (int i = 0; i < blocksAvailable; i++) {
            byte[] slice = Arrays.copyOfRange(data, i * 32, (i + 1) * 32);
            int distinct = ExperimentUtil.distinctByteCount(slice);
            if (distinct > 4) {
                blocksPassing++;
            }
            if (distinct < minDistinct) {
                minDistinct = distinct;
            }
        }

        double approxPValue = approxChiSquaredUpperTailPValue(chiSquared, 255);

        return new StreamStats(
                id,
                description,
                unpredictable,
                n,
                totalBits,
                ones,
                onesRatio,
                Math.abs(onesRatio - 0.5),
                shannonEntropy,
                chiSquared,
                approxPValue,
                minFreq,
                maxFreq,
                expectedFreq,
                freqStdDev,
                lag1Correlation,
                blocksAvailable,
                blocksPassing,
                blocksAvailable > 0 ? minDistinct : 0,
                freq
        );
    }

    /**
     * Wilson-Hilferty cube-root normal approximation for the upper-tail p-value of a
     * chi-squared distribution with high degrees of freedom (df = 255).
     */
    static double approxChiSquaredUpperTailPValue(double chiSquared, int df) {
        double k = df;
        double z = (Math.cbrt(chiSquared / k) - (1.0 - 2.0 / (9.0 * k))) / Math.sqrt(2.0 / (9.0 * k));
        return 0.5 * erfc(z / Math.sqrt(2.0));
    }

    // Abramowitz & Stegun 7.1.26 rational approximation for complementary error function erfc(x).
    private static double erfc(double x) {
        double ax = Math.abs(x);
        double t = 1.0 / (1.0 + 0.5 * ax);
        double poly = t * Math.exp(-ax * ax
                - 1.26551223
                + t * (1.00002368
                + t * (0.37409196
                + t * (0.09678418
                + t * (-0.18628806
                + t * (0.27886807
                + t * (-1.13520398
                + t * (1.48851587
                + t * (-0.82215223
                + t * 0.17087277)))))))));
        return x >= 0.0 ? poly : 2.0 - poly;
    }
}
