package com.gnm.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class LoginThrottleTest {

    @Test
    void blocksLoginAfterFiveFailuresForFifteenMinutesAndResetsOnSuccess() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));
        Clock clock =
                new Clock() {
                    @Override
                    public ZoneOffset getZone() {
                        return ZoneOffset.UTC;
                    }

                    @Override
                    public Clock withZone(java.time.ZoneId zone) {
                        return this;
                    }

                    @Override
                    public Instant instant() {
                        return now.get();
                    }
                };

        LoginThrottle throttle = new LoginThrottle(clock);

        for (int i = 0; i < 4; i++) {
            throttle.recordLoginFailure("Alice", "10.0.0.10");
            assertFalse(throttle.isLoginBlocked("alice", "10.0.0.10"));
        }
        throttle.recordLoginFailure("alice", "10.0.0.10");
        assertTrue(throttle.isLoginBlocked("alice", "10.0.0.10"));
        assertTrue(throttle.isLoginBlocked("bob", "10.0.0.10"), "IP should also be locked out");

        // Advance 14m59s -> still locked
        now.set(now.get().plusSeconds(14 * 60 + 59));
        assertTrue(throttle.isLoginBlocked("alice", "10.0.0.10"));

        // Advance past 15m -> unlocked
        now.set(now.get().plusSeconds(2));
        assertFalse(throttle.isLoginBlocked("alice", "10.0.0.10"));
        assertFalse(throttle.isLoginBlocked("bob", "10.0.0.10"));

        // Success clears counter
        for (int i = 0; i < 4; i++) {
            throttle.recordLoginFailure("alice", "10.0.0.20");
        }
        throttle.recordLoginSuccess("alice", "10.0.0.20");
        throttle.recordLoginFailure("alice", "10.0.0.20");
        assertFalse(throttle.isLoginBlocked("alice", "10.0.0.20"));
    }

    @Test
    void blocksVaultUnsealAfterThreeFailuresForFiveMinutes() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));
        Clock clock =
                new Clock() {
                    @Override
                    public ZoneOffset getZone() {
                        return ZoneOffset.UTC;
                    }

                    @Override
                    public Clock withZone(java.time.ZoneId zone) {
                        return this;
                    }

                    @Override
                    public Instant instant() {
                        return now.get();
                    }
                };

        LoginThrottle throttle = new LoginThrottle(clock);

        throttle.recordVaultFailure("10.0.0.5");
        throttle.recordVaultFailure("10.0.0.5");
        assertFalse(throttle.isVaultBlocked("10.0.0.5"));
        throttle.recordVaultFailure("10.0.0.5");
        assertTrue(throttle.isVaultBlocked("10.0.0.5"));

        now.set(now.get().plusSeconds(5 * 60 + 1));
        assertFalse(throttle.isVaultBlocked("10.0.0.5"));
    }
}
