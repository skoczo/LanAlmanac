package com.gnm.topology;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

@QuarkusTest
class TopologyEngineTest {

    @Inject TopologyEngine topologyEngine;

    @Test
    void testRunTopologyScanDoesNotThrow() {
        assertDoesNotThrow(() -> topologyEngine.runTopologyScan());
    }
}
