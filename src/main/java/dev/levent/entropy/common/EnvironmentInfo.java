package dev.levent.entropy.common;

import java.lang.management.ManagementFactory;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Captures host, JVM, and cryptographic provider metadata alongside measured results.
 */
public final class EnvironmentInfo {

    private EnvironmentInfo() {
    }

    public static Map<String, Object> capture() {
        SecureRandom defaultSr = new SecureRandom();
        String strongAlgorithm = "unavailable";
        String strongProvider = "unavailable";
        try {
            SecureRandom strongSr = SecureRandom.getInstanceStrong();
            strongAlgorithm = strongSr.getAlgorithm();
            strongProvider = strongSr.getProvider().getName();
        } catch (NoSuchAlgorithmException ignored) {
            // Recorded as unavailable.
        }

        String userHome = System.getProperty("user.home", "");
        List<String> jvmArgs = ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                .map(arg -> (!userHome.isEmpty() && arg.contains(userHome))
                        ? arg.replace(userHome, "~")
                        : arg)
                .toList();

        Map<String, Object> info = new LinkedHashMap<>();
        info.put("capturedAtUtc", Instant.now().toString());
        info.put("javaVersion", System.getProperty("java.version"));
        info.put("javaRuntimeVersion", System.getProperty("java.runtime.version"));
        info.put("javaVendor", System.getProperty("java.vendor"));
        info.put("javaVmName", System.getProperty("java.vm.name"));
        info.put("javaVmVersion", System.getProperty("java.vm.version"));
        info.put("osName", System.getProperty("os.name"));
        info.put("osVersion", System.getProperty("os.version"));
        info.put("osArch", System.getProperty("os.arch"));
        info.put("availableProcessors", Runtime.getRuntime().availableProcessors());
        info.put("maxHeapBytes", Runtime.getRuntime().maxMemory());
        info.put("jvmInputArguments", jvmArgs);
        info.put("secureRandomDefaultAlgorithm", defaultSr.getAlgorithm());
        info.put("secureRandomDefaultProvider", defaultSr.getProvider().getName());
        info.put("secureRandomStrongAlgorithm", strongAlgorithm);
        info.put("secureRandomStrongProvider", strongProvider);
        return info;
    }
}
