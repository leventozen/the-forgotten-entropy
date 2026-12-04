package dev.levent.entropy.expb;

import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.AirGappedKeyGenerator;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.OfflineObserver;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.PublicVerificationArtifact;
import dev.levent.entropy.expb.OfflineSeedRecoveryExperiment.RecoveryAttempt;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class OfflineSeedRecoveryExperimentTest {

    @Test
    @DisplayName("Offline observer recovers synthetic secret from bounded domain using only the public verification tag")
    void offlineObserverRecoversSecretWithoutAccessingGenerator() {
        int domainSize = 1 << 14; // 16,384 synthetic candidates for fast unit test
        int hiddenSyntheticSeed = 11_337;

        AirGappedKeyGenerator airGapped = new AirGappedKeyGenerator(hiddenSyntheticSeed, domainSize);
        PublicVerificationArtifact publicOnly = airGapped.exportPublicArtifact();

        OfflineObserver observer = new OfflineObserver();
        RecoveryAttempt attempt = observer.recoverOffline(publicOnly);

        assertTrue(attempt.recovered());
        assertEquals(hiddenSyntheticSeed, attempt.recoveredSeed());
        assertEquals(hiddenSyntheticSeed + 1L, attempt.candidatesEvaluated());
        assertTrue(airGapped.matchesInternalSecret(attempt.recoveredSecretKey()));
    }

    @Test
    @DisplayName("Public verification artifact exposes only a 256-bit digest, never raw seed or secret")
    void publicArtifactIs32Bytes() {
        AirGappedKeyGenerator airGapped = new AirGappedKeyGenerator(123, 1024);
        PublicVerificationArtifact artifact = airGapped.exportPublicArtifact();
        assertEquals(32, artifact.publicTagCopy().length);
        assertEquals(1024, artifact.seedDomainSize());
    }
}
