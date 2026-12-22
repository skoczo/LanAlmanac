package com.gnm.notify;

import com.gnm.model.ThreatEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.ObservesAsync;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.jboss.logging.Logger;

/**
 * Fans out security and system notifications to enabled {@link NotificationSink} implementations
 * with per-event rate limiting and failure isolation so sink outages never block discovery.
 */
@ApplicationScoped
public class NotificationDispatcher {

    private static final Logger LOG = Logger.getLogger(NotificationDispatcher.class);
    private static final Duration RATE_LIMIT_WINDOW = Duration.ofSeconds(60);
    private static final int MAX_RATE_LIMIT_ENTRIES = 1000;

    private final Instance<NotificationSink> sinkInstance;
    private final List<NotificationSink> explicitSinks;
    private final Clock clock;

    private final Map<String, Instant> lastDispatchedAt = new ConcurrentHashMap<>();
    private final AtomicLong dispatchedCount = new AtomicLong();
    private final AtomicLong failedCount = new AtomicLong();
    private final AtomicLong rateLimitedCount = new AtomicLong();

    @Inject
    public NotificationDispatcher(Instance<NotificationSink> sinkInstance, Clock clock) {
        this.sinkInstance = sinkInstance;
        this.explicitSinks = null;
        this.clock = clock;
    }

    public NotificationDispatcher(List<NotificationSink> sinks, Clock clock) {
        this.sinkInstance = null;
        this.explicitSinks = sinks != null ? List.copyOf(sinks) : List.of();
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    public void onThreatEvent(@ObservesAsync ThreatEvent threat) {
        if (threat == null) {
            return;
        }
        NotificationMessage msg =
                new NotificationMessage(
                        "THREAT_DETECTED",
                        threat.severity != null ? threat.severity : "MEDIUM",
                        "Security Threat Detected",
                        threat.description != null
                                ? threat.description
                                : "Security anomaly detected",
                        threat.physicalDeviceId != null ? threat.physicalDeviceId.toString() : null,
                        threat.detectedAt != null ? threat.detectedAt : now());
        dispatchAsync(msg);
    }

    public void dispatchAsync(NotificationMessage message) {
        Thread.startVirtualThread(() -> dispatch(message));
    }

    public Map<String, Object> dispatch(NotificationMessage message) {
        return dispatchInternal(message, true);
    }

    public Map<String, Object> sendTestAlert() {
        NotificationMessage testMsg =
                new NotificationMessage(
                        "TEST_ALERT",
                        "LOW",
                        "LanAlmanac Test Notification",
                        "Notification channel test initiated by administrator.",
                        null,
                        now());
        return dispatchInternal(testMsg, false);
    }

    private Map<String, Object> dispatchInternal(
            NotificationMessage message, boolean applyRateLimit) {
        if (message == null) {
            return Map.of("attempted", 0, "succeeded", 0, "failed", 0);
        }
        if (applyRateLimit && isRateLimited(message)) {
            rateLimitedCount.incrementAndGet();
            return Map.of("attempted", 0, "succeeded", 0, "failed", 0, "rateLimited", true);
        }

        List<NotificationSink> enabled = new ArrayList<>();
        for (NotificationSink sink : resolveSinks()) {
            try {
                if (sink != null && sink.isEnabled()) {
                    enabled.add(sink);
                }
            } catch (Exception e) {
                LOG.debugf("Failed checking sink enabled state: %s", e.getMessage());
            }
        }

        if (enabled.isEmpty()) {
            return Map.of("attempted", 0, "succeeded", 0, "failed", 0);
        }

        AtomicInteger succeeded = new AtomicInteger();
        AtomicInteger failed = new AtomicInteger();
        List<Thread> workers = new ArrayList<>(enabled.size());

        for (NotificationSink sink : enabled) {
            workers.add(
                    Thread.startVirtualThread(
                            () -> {
                                try {
                                    sink.send(message);
                                    dispatchedCount.incrementAndGet();
                                    succeeded.incrementAndGet();
                                } catch (Exception e) {
                                    failedCount.incrementAndGet();
                                    failed.incrementAndGet();
                                    LOG.warnf(
                                            "Notification sink '%s' delivery failed: %s",
                                            sink.name(), e.getMessage());
                                }
                            }));
        }

        for (Thread t : workers) {
            try {
                t.join(Duration.ofSeconds(6));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        return Map.of(
                "attempted", enabled.size(),
                "succeeded", succeeded.get(),
                "failed", failed.get());
    }

    private boolean isRateLimited(NotificationMessage msg) {
        Instant now = now();
        if (lastDispatchedAt.size() >= MAX_RATE_LIMIT_ENTRIES) {
            lastDispatchedAt
                    .entrySet()
                    .removeIf(e -> e.getValue().plus(RATE_LIMIT_WINDOW).isBefore(now));
            if (lastDispatchedAt.size() >= MAX_RATE_LIMIT_ENTRIES) {
                lastDispatchedAt.clear();
            }
        }
        String key =
                (msg.eventType() != null ? msg.eventType() : "")
                        + "|"
                        + (msg.deviceId() != null ? msg.deviceId() : "")
                        + "|"
                        + (msg.title() != null ? msg.title() : "");
        Instant prev = lastDispatchedAt.get(key);
        if (prev != null && prev.plus(RATE_LIMIT_WINDOW).isAfter(now)) {
            return true;
        }
        lastDispatchedAt.put(key, now);
        return false;
    }

    private Iterable<NotificationSink> resolveSinks() {
        if (explicitSinks != null) {
            return explicitSinks;
        }
        return sinkInstance != null ? sinkInstance : List.of();
    }

    private Instant now() {
        return clock != null ? clock.instant() : Instant.now();
    }

    public long getDispatchedCount() {
        return dispatchedCount.get();
    }

    public long getFailedCount() {
        return failedCount.get();
    }

    public long getRateLimitedCount() {
        return rateLimitedCount.get();
    }
}
