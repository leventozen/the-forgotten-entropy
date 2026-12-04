package dev.levent.entropy.expe;

import dev.levent.entropy.expe.StatisticalIndistinguishabilityExperiment.StreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class StatisticalIndistinguishabilityExperimentTest {

    @Test
    @DisplayName("Predictable fixed-seed streams look statistically uniform yet are completely deterministic")
    void predictableGeneratorsPassBasicUniformityChecks() {
        StatisticalIndistinguishabilityExperiment exp = new StatisticalIndistinguishabilityExperiment();
        List<StreamStats> stats = exp.run(100_000);

        assertEquals(3, stats.size());
        for (StreamStats s : stats) {
            // All three (1 CSPRNG + 2 zero-entropy fixed-seed streams) appear statistically balanced
            assertTrue(s.empiricalShannonEntropyBitsPerByte() > 7.99,
                    s.generatorId() + " Shannon entropy expected > 7.99, got " + s.empiricalShannonEntropyBitsPerByte());
            assertTrue(s.bitBalanceDeviationFromHalf() < 0.01,
                    s.generatorId() + " bit balance deviation expected < 0.01, got " + s.bitBalanceDeviationFromHalf());
            assertEquals(s.blocksChecked32Bytes(), s.blocksPassingDistinctBytesGt4(),
                    s.generatorId() + " should pass distinct-bytes > 4 on all 32-byte blocks");
        }

        // Prove determinism of the SHA-256 fixed-seed stream despite healthy statistics
        byte[] first = StatisticalIndistinguishabilityExperiment.generateFixedSeedSha256CounterStream(0x0A8CE26FL, 64);
        byte[] second = StatisticalIndistinguishabilityExperiment.generateFixedSeedSha256CounterStream(0x0A8CE26FL, 64);
        assertArrayEquals(first, second);
    }
}
