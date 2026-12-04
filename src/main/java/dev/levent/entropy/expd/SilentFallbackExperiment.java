package dev.levent.entropy.expd;

import dev.levent.entropy.common.ExperimentUtil;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Experiment D runner — captures empirical proof that:
 * 1. Under a presence-only configuration guard with entropy.secure.enabled=0,
 *    SecureRandomEntropySource is available on the classpath, yet KeyGenerationService
 *    silently binds WeakLabPrngEntropySource.
 * 2. All ordinary functional checks pass (key length, AES-GCM round-trip, distinct consecutive keys,
 *    distinct-byte check > 4).
 * 3. Provenance inspection detects the misbound backend immediately.
 * 4. Fail-closed factory rejects both misconfiguration (enabled=0) and unavailable provider names.
 */
public final class SilentFallbackExperiment {

    public Map<String, Object> run() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("experiment", "D");
        result.put("title", "The silent RNG fallback");

        // 1. Misconfigured vulnerable path: property is defined, but set to "0"
        EntropyConfig misconfigured = EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "0");
        EntropySource vulnerableSource = EntropySourceFactory.createVulnerable(misconfigured);
        KeyGenerationService vulnerableService = new KeyGenerationService(vulnerableSource, false);

        SecretKey key1 = vulnerableService.generateAes256Key();
        SecretKey key2 = vulnerableService.generateAes256Key();
        byte[] raw1 = key1.getEncoded();
        byte[] raw2 = key2.getEncoded();

        boolean aesGcmRoundTripSucceeded;
        try {
            aesGcmRoundTripSucceeded = vulnerableService.verifyAesGcmRoundTrip(
                    key1, "synthetic-payload-for-functional-check".getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            aesGcmRoundTripSucceeded = false;
        }

        // Verify that a fresh vulnerable instance with the exact same misconfiguration reproduces key1 identically
        EntropySource secondVulnerableSource = EntropySourceFactory.createVulnerable(misconfigured);
        byte[] reproducedKey1 = new KeyGenerationService(secondVulnerableSource, false).generateAes256Key().getEncoded();
        boolean deterministicKeyReproducedAcrossInstances = Arrays.equals(raw1, reproducedKey1);

        Map<String, Object> vulnerableRun = new LinkedHashMap<>();
        vulnerableRun.put("config", misconfigured.asMap());
        vulnerableRun.put("secureImplementationAvailableOnClasspath", true);
        vulnerableRun.put("resolvedImplementation", vulnerableService.activeProvenance().implementationClass());
        vulnerableRun.put("resolvedKind", vulnerableService.activeProvenance().kind().name());
        vulnerableRun.put("approvedForKeyGeneration", vulnerableService.activeProvenance().approvedForKeyGeneration());
        vulnerableRun.put("functionalCheck_keyLengthIs256Bits", raw1.length == 32 && raw2.length == 32);
        vulnerableRun.put("functionalCheck_consecutiveKeysDistinct", !Arrays.equals(raw1, raw2));
        vulnerableRun.put("functionalCheck_distinctByteCountExceeds4",
                ExperimentUtil.distinctByteCount(raw1) > 4 && ExperimentUtil.distinctByteCount(raw2) > 4);
        vulnerableRun.put("functionalCheck_key1DistinctBytes", ExperimentUtil.distinctByteCount(raw1));
        vulnerableRun.put("functionalCheck_aes256GcmRoundTripPassed", aesGcmRoundTripSucceeded);
        vulnerableRun.put("securityCheck_deterministicKeyReproducedAcrossInstances", deterministicKeyReproducedAcrossInstances);
        result.put("vulnerableMisconfiguredPath", vulnerableRun);

        // 2. Fail-closed behavior on misconfiguration ("0")
        boolean failClosedRejectedDisabledFlag = false;
        String disabledErrorMessage = "";
        try {
            EntropySourceFactory.createFailClosed(misconfigured);
        } catch (EntropyConfigurationException e) {
            failClosedRejectedDisabledFlag = true;
            disabledErrorMessage = e.getMessage();
        }

        // 3. Fail-closed behavior when a required secure provider is unavailable
        Map<String, String> missingProviderProps = new LinkedHashMap<>();
        missingProviderProps.put(EntropyConfig.KEY_SECURE_ENABLED, "true");
        missingProviderProps.put(EntropyConfig.KEY_PROVIDER_ALGORITHM, "NON_EXISTENT_HW_DRBG");
        missingProviderProps.put(EntropyConfig.KEY_PROVIDER_NAME, "NON_EXISTENT_HSM_PROVIDER");
        EntropyConfig missingProviderConfig = new EntropyConfig(missingProviderProps);

        boolean failClosedRejectedUnavailableProvider = false;
        String unavailableProviderError = "";
        try {
            EntropySourceFactory.createFailClosed(missingProviderConfig);
        } catch (EntropyConfigurationException e) {
            failClosedRejectedUnavailableProvider = true;
            unavailableProviderError = e.getMessage();
        }

        // Compare: vulnerable factory silently falls back on the exact same unavailable provider!
        EntropySource vulnerableMissingProviderSource = EntropySourceFactory.createVulnerable(missingProviderConfig);

        // 4. Fail-closed happy path with explicit enabled="true"
        EntropyConfig validConfig = EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "true");
        EntropySource approvedSource = EntropySourceFactory.createFailClosed(validConfig);
        KeyGenerationService hardenedService = new KeyGenerationService(approvedSource, true);
        SecretKey hardenedKey = hardenedService.generateAes256Key();

        Map<String, Object> failClosedRun = new LinkedHashMap<>();
        failClosedRun.put("rejectedDisabledFlagZero", failClosedRejectedDisabledFlag);
        failClosedRun.put("disabledFlagErrorMessage", disabledErrorMessage);
        failClosedRun.put("rejectedUnavailableProvider", failClosedRejectedUnavailableProvider);
        failClosedRun.put("unavailableProviderErrorMessage", unavailableProviderError);
        failClosedRun.put("vulnerableFactoryFallbackOnUnavailableProvider",
                vulnerableMissingProviderSource.provenance().implementationClass());
        failClosedRun.put("approvedPathImplementation", hardenedService.activeProvenance().implementationClass());
        failClosedRun.put("approvedPathProvider", hardenedService.activeProvenance().providerName());
        failClosedRun.put("approvedPathAlgorithm", hardenedService.activeProvenance().algorithm());
        failClosedRun.put("approvedPathKeyLengthBits", hardenedKey.getEncoded().length * 8);
        result.put("failClosedHardenedPath", failClosedRun);

        return result;
    }
}
