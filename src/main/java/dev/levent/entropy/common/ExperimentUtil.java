package dev.levent.entropy.common;

import java.util.Arrays;
import java.util.HexFormat;

/**
 * Small formatting and descriptive-statistics utilities shared across experiments.
 */
public final class ExperimentUtil {

    private static final HexFormat HEX = HexFormat.of();

    private ExperimentUtil() {
    }

    public static String toHex(byte[] bytes) {
        return HEX.formatHex(bytes);
    }

    public static int distinctByteCount(byte[] bytes) {
        boolean[] seen = new boolean[256];
        int count = 0;
        for (byte b : bytes) {
            int idx = b & 0xFF;
            if (!seen[idx]) {
                seen[idx] = true;
                count++;
            }
        }
        return count;
    }

    public static int hammingDistanceBits(byte[] a, byte[] b) {
        if (a.length != b.length) {
            throw new IllegalArgumentException("Arrays must have equal length");
        }
        int distance = 0;
        for (int i = 0; i < a.length; i++) {
            distance += Integer.bitCount((a[i] ^ b[i]) & 0xFF);
        }
        return distance;
    }

    public record TimingSummary(
            int runs,
            double minMs,
            double medianMs,
            double meanMs,
            double p95Ms,
            double maxMs,
            double stdDevMs
    ) {
    }

    public static TimingSummary summarizeNanos(long[] nanos) {
        if (nanos.length == 0) {
            throw new IllegalArgumentException("At least one measurement is required");
        }
        double[] ms = new double[nanos.length];
        double sum = 0.0;
        for (int i = 0; i < nanos.length; i++) {
            ms[i] = nanos[i] / 1_000_000.0;
            sum += ms[i];
        }
        Arrays.sort(ms);
        double mean = sum / ms.length;
        double median = (ms.length % 2 == 1)
                ? ms[ms.length / 2]
                : (ms[ms.length / 2 - 1] + ms[ms.length / 2]) / 2.0;
        int p95Index = Math.min(ms.length - 1, (int) Math.ceil(0.95 * ms.length) - 1);
        double variance = 0.0;
        for (double v : ms) {
            double diff = v - mean;
            variance += diff * diff;
        }
        double stdDev = ms.length > 1 ? Math.sqrt(variance / (ms.length - 1)) : 0.0;
        return new TimingSummary(ms.length, ms[0], median, mean, ms[p95Index], ms[ms.length - 1], stdDev);
    }
}
