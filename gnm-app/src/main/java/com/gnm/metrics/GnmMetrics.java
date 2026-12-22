package com.gnm.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Duration;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/** Central Micrometer instrumentation registry for GreatNetworkManager. */
@ApplicationScoped
public class GnmMetrics {

    private final MeterRegistry registry;
    private final Counter sightingsOffered;
    private final Counter sightingsDroppedQueueFull;
    private final Timer sightingLatency;
    private final Timer scanDuration;
    private final Counter scansFailed;
    private final Counter fingerprintDropped;

    @Inject
    public GnmMetrics(MeterRegistry registry) {
        this.registry = registry;
        this.sightingsOffered =
                Counter.builder("gnm.sightings.offered")
                        .description("Total network sightings offered to ingest queue")
                        .register(registry);
        this.sightingsDroppedQueueFull =
                Counter.builder("gnm.sightings.dropped")
                        .description("Total network sightings dropped")
                        .tag("reason", "queue_full")
                        .register(registry);
        this.fingerprintDropped =
                Counter.builder("gnm.fingerprint.dropped")
                        .description("Sightings dropped due to fingerprint worker saturation")
                        .register(registry);
        this.sightingLatency =
                Timer.builder("gnm.sighting.latency")
                        .description("End-to-end network sighting processing duration")
                        .register(registry);
        this.scanDuration =
                Timer.builder("gnm.scan.duration")
                        .description("Active background port scan duration")
                        .register(registry);
        this.scansFailed =
                Counter.builder("gnm.scans.failed")
                        .description("Total failed active port scans")
                        .register(registry);
    }

    public void registerQueueDepthGauge(IntSupplier depthSupplier) {
        Gauge.builder("gnm.sighting.queue.depth", depthSupplier, IntSupplier::getAsInt)
                .description("Current queued sightings awaiting fingerprinting")
                .register(registry);
    }

    public void registerVaultUnsealedGauge(BooleanSupplier unsealedSupplier) {
        Gauge.builder("gnm.vault.unsealed", unsealedSupplier, s -> s.getAsBoolean() ? 1.0 : 0.0)
                .description("Whether CredentialVault is currently unsealed (1=unsealed, 0=sealed)")
                .register(registry);
    }

    public void recordSightingOffered(boolean accepted) {
        sightingsOffered.increment();
        if (!accepted) {
            sightingsDroppedQueueFull.increment();
        }
    }

    public void recordFingerprintDropped() {
        fingerprintDropped.increment();
    }

    public void recordSightingLatency(Duration duration) {
        if (duration != null && !duration.isNegative()) {
            sightingLatency.record(duration);
        }
    }

    public void recordProbe(String probeName, Duration duration, boolean success) {
        String safeName = probeName == null || probeName.isBlank() ? "unknown" : probeName;
        if (duration != null && !duration.isNegative()) {
            Timer.builder("gnm.probe.duration")
                    .description("Network probe execution latency")
                    .tag("probe", safeName)
                    .register(registry)
                    .record(duration);
        }
        if (!success) {
            Counter.builder("gnm.probe.failures")
                    .description("Network probe failures")
                    .tag("probe", safeName)
                    .register(registry)
                    .increment();
        }
    }

    public void recordScan(Duration duration, boolean success) {
        if (duration != null && !duration.isNegative()) {
            scanDuration.record(duration);
        }
        if (!success) {
            scansFailed.increment();
        }
    }

    public void recordWorkerCall(String operation, String outcome, Duration duration) {
        String safeOp = operation == null || operation.isBlank() ? "unknown" : operation;
        String safeOutcome = outcome == null || outcome.isBlank() ? "unknown" : outcome;
        if (duration != null && !duration.isNegative()) {
            Timer.builder("gnm.worker.calls")
                    .description("Package worker HTTP/TLS call latency and outcome")
                    .tag("op", safeOp)
                    .tag("outcome", safeOutcome)
                    .register(registry)
                    .record(duration);
        }
    }
}
