package com.gnm.discovery;

import static org.junit.jupiter.api.Assertions.*;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

@QuarkusTest
class IcmpSweeperTest {

    @Inject IcmpSweeper icmpSweeper;

    @Test
    void testCheckTargetReachableLocalhost() {
        // Localhost (127.0.0.1) should respond to reachability check
        boolean reachable = icmpSweeper.checkTargetReachable("127.0.0.1");
        assertTrue(reachable, "127.0.0.1 should be reachable");
    }

    @Test
    void testCheckTargetReachableInvalidIp() {
        // Non-existent IP in private range should return false or not crash
        boolean reachable = icmpSweeper.checkTargetReachable("192.0.2.254");
        assertFalse(reachable);
    }

    @Test
    void testCheckTargetReachableUsesInJvmIcmpWhenExternalPingUnavailable() {
        assertTrue(
                icmpSweeper.checkInJvmIcmp("127.0.0.1"),
                "127.0.0.1 must be reachable via in-JVM InetAddress.isReachable");
        assertFalse(icmpSweeper.checkInJvmIcmp("192.0.2.254"));
    }
}
