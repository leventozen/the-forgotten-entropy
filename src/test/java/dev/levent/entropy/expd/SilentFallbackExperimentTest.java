package dev.levent.entropy.expd;

import dev.levent.entropy.common.ExperimentUtil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SilentFallbackExperimentTest {

    @Nested
    @DisplayName("Ordinary functional tests pass even when misconfigured to the weak PRNG")
    class FunctionalTestsMissSilentFallback {

        @Test
        @DisplayName("Misconfigured service still produces valid 256-bit keys that pass AES-256-GCM and distinct-byte checks")
        void functionalChecksPassOnMisconfiguredWeakBackend() throws Exception {
            EntropyConfig misconfigured = EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "0");
            EntropySource source = EntropySourceFactory.createVulnerable(misconfigured);
            KeyGenerationService service = new KeyGenerationService(source, false);

            SecretKey key1 = service.generateAes256Key();
            SecretKey key2 = service.generateAes256Key();

            // Every conventional functional assertion passes:
            assertEquals(32, key1.getEncoded().length);
            assertEquals(32, key2.getEncoded().length);
            assertFalse(Arrays.equals(key1.getEncoded(), key2.getEncoded()));
            assertTrue(ExperimentUtil.distinctByteCount(key1.getEncoded()) > 4);
            assertTrue(service.verifyAesGcmRoundTrip(key1, "hello-world".getBytes(StandardCharsets.UTF_8)));
        }
    }

    @Nested
    @DisplayName("Security-oriented tests detect the wrong execution path and enforce fail-closed behavior")
    class SecurityTestsCatchMisbinding {

        @Test
        @DisplayName("Negative control: provenance check exposes that vulnerable factory silently bound WeakLabPrngEntropySource")
        void negativeControlDetectsSilentFallbackInVulnerableFactory() {
            EntropyConfig misconfigured = EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "0");
            EntropySource resolved = EntropySourceFactory.createVulnerable(misconfigured);

            assertEquals(WeakLabPrngEntropySource.class.getName(), resolved.provenance().implementationClass());
            assertEquals(EntropyProvenance.SourceKind.SYNTHETIC_LAB_PRNG, resolved.provenance().kind());
            assertFalse(resolved.provenance().approvedForKeyGeneration());

            // KeyGenerationService with provenance enforcement refuses the misbound backend
            assertThrows(EntropyConfigurationException.class,
                    () -> new KeyGenerationService(resolved, true));
        }

        @Test
        @DisplayName("Fail-closed factory rejects disabled flag and unavailable provider")
        void failClosedRejectsDisabledFlagAndUnavailableProvider() {
            assertThrows(EntropyConfigurationException.class,
                    () -> EntropySourceFactory.createFailClosed(
                            EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "0")));
            assertThrows(EntropyConfigurationException.class,
                    () -> EntropySourceFactory.createFailClosed(
                            EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "false")));
            assertThrows(EntropyConfigurationException.class,
                    () -> EntropySourceFactory.createFailClosed(
                            new EntropyConfig(Map.of())));

            Map<String, String> props = new LinkedHashMap<>();
            props.put(EntropyConfig.KEY_SECURE_ENABLED, "true");
            props.put(EntropyConfig.KEY_PROVIDER_ALGORITHM, "NON_EXISTENT_HW_DRBG");
            props.put(EntropyConfig.KEY_PROVIDER_NAME, "NON_EXISTENT_PROVIDER");
            EntropyConfig missingProvider = new EntropyConfig(props);

            assertThrows(EntropyConfigurationException.class,
                    () -> EntropySourceFactory.createFailClosed(missingProvider));

            // Contrast: vulnerable factory silently falls back instead of failing closed
            EntropySource vulnerableResolved = EntropySourceFactory.createVulnerable(missingProvider);
            assertFalse(vulnerableResolved.provenance().approvedForKeyGeneration());
        }

        @Test
        @DisplayName("Fail-closed factory binds approved SecureRandomEntropySource when explicitly enabled")
        void failClosedBindsApprovedSecureRandom() throws Exception {
            EntropyConfig valid = EntropyConfig.of(EntropyConfig.KEY_SECURE_ENABLED, "true");
            EntropySource source = EntropySourceFactory.createFailClosed(valid);
            KeyGenerationService service = new KeyGenerationService(source, true);

            assertEquals(SecureRandomEntropySource.class.getName(), service.activeProvenance().implementationClass());
            assertEquals(EntropyProvenance.SourceKind.OS_OR_JCA_CSPRNG, service.activeProvenance().kind());
            assertTrue(service.activeProvenance().approvedForKeyGeneration());

            SecretKey key = service.generateAes256Key();
            assertEquals(32, key.getEncoded().length);
            assertTrue(service.verifyAesGcmRoundTrip(key, "verified-path".getBytes(StandardCharsets.UTF_8)));
        }
    }
}
