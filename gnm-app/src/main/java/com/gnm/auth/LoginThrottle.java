package com.gnm.auth;

import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory sliding-window rate limiter and lockout tracker for login and vault unseal attempts.
 */
@ApplicationScoped
public class LoginThrottle {

    public static final int LOGIN_MAX_ATTEMPTS = 5;
    public static final Duration LOGIN_WINDOW = Duration.ofMinutes(15);
    public static final Duration LOGIN_LOCKOUT = Duration.ofMinutes(15);

    public static final int VAULT_MAX_ATTEMPTS = 3;
    public static final Duration VAULT_WINDOW = Duration.ofMinutes(5);
    public static final Duration VAULT_LOCKOUT = Duration.ofMinutes(5);

    private static final int MAX_ENTRIES = 10_000;

    private static final class AttemptState {
        int failures;
        Instant windowStart;
        Instant lockedUntil;
    }

    private final Clock clock;
    private final Map<String, AttemptState> buckets = new ConcurrentHashMap<>();

    @Inject
    public LoginThrottle() {
        this(Clock.systemUTC());
    }

    public LoginThrottle(Clock clock) {
        this.clock = clock;
    }

    public boolean isLoginBlocked(String username, String ipAddress) {
        Instant now = clock.instant();
        return isBlocked(userKey(username), now) || isBlocked(ipKey("login", ipAddress), now);
    }

    public void recordLoginFailure(String username, String ipAddress) {
        Instant now = clock.instant();
        recordFailure(userKey(username), now, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW, LOGIN_LOCKOUT);
        recordFailure(
                ipKey("login", ipAddress), now, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW, LOGIN_LOCKOUT);
    }

    public void recordLoginSuccess(String username, String ipAddress) {
        String uKey = userKey(username);
        if (uKey != null) {
            buckets.remove(uKey);
        }
        String iKey = ipKey("login", ipAddress);
        if (iKey != null) {
            buckets.remove(iKey);
        }
    }

    public boolean isVaultBlocked(String ipAddress) {
        return isBlocked(ipKey("vault", ipAddress), clock.instant());
    }

    public void recordVaultFailure(String ipAddress) {
        recordFailure(
                ipKey("vault", ipAddress),
                clock.instant(),
                VAULT_MAX_ATTEMPTS,
                VAULT_WINDOW,
                VAULT_LOCKOUT);
    }

    public void recordVaultSuccess(String ipAddress) {
        String iKey = ipKey("vault", ipAddress);
        if (iKey != null) {
            buckets.remove(iKey);
        }
    }

    public void clearForTest() {
        buckets.clear();
    }

    @Scheduled(every = "5m", identity = "login-throttle-cleanup")
    void purgeExpired() {
        Instant now = clock.instant();
        buckets.entrySet()
                .removeIf(
                        e -> {
                            AttemptState s = e.getValue();
                            synchronized (s) {
                                boolean lockExpired =
                                        s.lockedUntil == null || now.isAfter(s.lockedUntil);
                                boolean windowExpired =
                                        s.windowStart == null
                                                || now.isAfter(s.windowStart.plus(LOGIN_WINDOW));
                                return lockExpired && windowExpired;
                            }
                        });
    }

    private boolean isBlocked(String key, Instant now) {
        if (key == null) {
            return false;
        }
        AttemptState state = buckets.get(key);
        if (state == null) {
            return false;
        }
        synchronized (state) {
            if (state.lockedUntil != null) {
                if (now.isBefore(state.lockedUntil)) {
                    return true;
                }
                state.lockedUntil = null;
                state.failures = 0;
                state.windowStart = null;
            }
            return false;
        }
    }

    private void recordFailure(
            String key, Instant now, int maxAttempts, Duration window, Duration lockout) {
        if (key == null) {
            return;
        }
        if (buckets.size() >= MAX_ENTRIES) {
            purgeExpired();
        }
        AttemptState state = buckets.computeIfAbsent(key, k -> new AttemptState());
        synchronized (state) {
            if (state.lockedUntil != null && now.isBefore(state.lockedUntil)) {
                return;
            }
            if (state.windowStart == null || now.isAfter(state.windowStart.plus(window))) {
                state.windowStart = now;
                state.failures = 0;
                state.lockedUntil = null;
            }
            state.failures++;
            if (state.failures >= maxAttempts) {
                state.lockedUntil = now.plus(lockout);
            }
        }
    }

    private static String userKey(String username) {
        if (username == null || username.isBlank()) {
            return null;
        }
        return "login:user:" + username.trim().toLowerCase(Locale.ROOT);
    }

    private static String ipKey(String scope, String ipAddress) {
        String normalized =
                (ipAddress == null || ipAddress.isBlank()) ? "unknown" : ipAddress.trim();
        return scope + ":ip:" + normalized;
    }
}
