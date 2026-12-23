package com.gnm.discovery;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.util.Set;
import org.junit.jupiter.api.Test;

@QuarkusTest
class ArpScannerTest {

    @Inject ArpScanner arpScanner;

    @Test
    void testArpScanExecutesWithFallbackOrNative() {
        // When: scan() is invoked
        Set<String> discoveredIps = arpScanner.scan();

        // Then: Result should not be null, either running native ARP scan or failing gracefully to
        // fallback
        assertNotNull(discoveredIps, "ARP scanner should return a non-null set of IP addresses");
    }
}
