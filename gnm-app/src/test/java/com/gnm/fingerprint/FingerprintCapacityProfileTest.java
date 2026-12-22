package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintVector;
import com.gnm.model.GlobalSetting;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import org.jboss.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Parameterized capacity and resource-profile benchmark suite.
 *
 * <p>Excluded from normal unit test runs via {@code @Tag("perf")}. Run with:
 *
 * <pre>
 * ./gradlew :gnm-app:test -PincludePerf -PperfMaxCpus=2 -PperfMaxHeap=1g \
 *   --tests "*FingerprintCapacityProfileTest"
 * </pre>
 */
@QuarkusTest
@Tag("perf")
@TestProfile(FingerprintCapacityProfileTest.PerfSubnetProfile.class)
class FingerprintCapacityProfileTest {

    private static final Logger LOG = Logger.getLogger(FingerprintCapacityProfileTest.class);

    public static class PerfSubnetProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("gnm.subnet", "10.0.0.0/16");
        }
    }

    @Inject FingerprintEngine engine;
    @Inject NetworkSightingQueue sightingQueue;
    @Inject DeviceLivenessManager livenessManager;
    @Inject MeterRegistry meterRegistry;

    static IntStream neCountProvider() {
        String raw = System.getProperty("gnm.perf.counts", "250,500,1000,2500");
        return Arrays.stream(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .mapToInt(Integer::parseInt);
    }

    @BeforeEach
    void setup() {
        engine.flushAndClear();
        engine.setSkipActiveProbesForTest(false);
        livenessManager.awaitActiveChecks(Duration.ofSeconds(10));
        livenessManager.setReachabilityCheckForTest(null);
        livenessManager.clearCache();
        cleanDatabase();
    }

    @AfterEach
    void teardown() {
        engine.flushAndClear();
        engine.setSkipActiveProbesForTest(false);
        livenessManager.awaitActiveChecks(Duration.ofSeconds(10));
        livenessManager.setReachabilityCheckForTest(null);
        livenessManager.clearCache();
        cleanDatabase();
    }

    private void cleanDatabase() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            DeviceStatusHistory.deleteAll();
                            NetworkSighting.deleteAll();
                            NetworkIdentity.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();
                            GlobalSetting.deleteAll();
                        });
    }

    private static String ipForIndex(int i) {
        int octet3 = (i / 250) + 1;
        int octet4 = (i % 250) + 1;
        return "10.0." + octet3 + "." + octet4;
    }

    private static String macForIndex(int i) {
        int b3 = (i >> 16) & 0xFF;
        int b4 = (i >> 8) & 0xFF;
        int b5 = i & 0xFF;
        return String.format("00:11:22:%02X:%02X:%02X", b3, b4, b5);
    }

    private List<String> seedDevices(int count, DeviceStatus initialStatus, Instant lastSeen) {
        List<String> ips = new ArrayList<>(count);
        int batchSize = 250;
        for (int start = 0; start < count; start += batchSize) {
            int end = Math.min(count, start + batchSize);
            int batchStart = start;
            QuarkusTransaction.requiringNew()
                    .run(
                            () -> {
                                for (int i = batchStart; i < end; i++) {
                                    String ip = ipForIndex(i);
                                    String mac = macForIndex(i);
                                    ips.add(ip);

                                    PhysicalDevice dev = new PhysicalDevice();
                                    dev.displayName = "Cap Host " + i;
                                    dev.status = initialStatus;
                                    dev.firstSeen = lastSeen;
                                    dev.lastSeen = lastSeen;
                                    dev.consecutiveMissedProbes =
                                            initialStatus == DeviceStatus.OFFLINE ? 5 : 0;
                                    dev.persist();

                                    FingerprintVector vec = new FingerprintVector();
                                    vec.physicalDevice = dev;
                                    vec.dhcpOption55 = "1,3,6,15";
                                    vec.capturedAt = lastSeen;
                                    vec.persist();

                                    NetworkIdentity id = new NetworkIdentity();
                                    id.physicalDevice = dev;
                                    id.ipAddress = ip;
                                    id.macAddress = mac;
                                    id.firstSeen = lastSeen;
                                    id.lastSeen = lastSeen;
                                    id.current = true;
                                    id.persist();
                                }
                            });
        }
        return ips;
    }

    private double getCounterValue(String name) {
        var counter = meterRegistry.find(name).counter();
        return counter != null ? counter.count() : 0.0;
    }

    @ParameterizedTest(name = "capacityTier={0} NEs")
    @MethodSource("neCountProvider")
    void benchmarkCapacityTier(int neCount) throws InterruptedException {
        Instant past = Instant.now().minusSeconds(600);
        List<String> ips = seedDevices(neCount, DeviceStatus.OFFLINE, past);

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            GlobalSetting activeScan = new GlobalSetting();
                            activeScan.key = "ENABLE_ACTIVE_SCANNING";
                            activeScan.value = "true";
                            activeScan.persist();

                            GlobalSetting threshold = new GlobalSetting();
                            threshold.key = "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD";
                            threshold.value = "2";
                            threshold.persist();
                        });

        // 1. Burst sighting ingestion
        engine.setSkipActiveProbesForTest(true);
        double droppedBefore = getCounterValue("gnm.fingerprint.dropped");
        double queueDroppedBefore = getCounterValue("gnm.sightings.dropped");

        long burstStartNanos = System.nanoTime();
        Instant observedAt = Instant.now();
        for (int i = 0; i < neCount; i++) {
            NetworkSighting sighting = new NetworkSighting();
            sighting.ipAddress = ips.get(i);
            sighting.macAddress = macForIndex(i);
            sighting.source = "BPF_PASSIVE";
            sighting.observedAt = observedAt;
            assertTrue(sightingQueue.offer(sighting), "Queue rejected sighting at index " + i);
        }

        long deadline = System.currentTimeMillis() + 60_000L;
        while ((sightingQueue.size() > 0 || engine.getActiveProcessingCount() > 0)
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        long burstMs = Duration.ofNanos(System.nanoTime() - burstStartNanos).toMillis();

        assertEquals(0, sightingQueue.size(), "Queue did not drain within 60s for " + neCount);
        assertEquals(
                0,
                engine.getActiveProcessingCount(),
                "Workers still active after 60s for " + neCount);

        double workerDrops = getCounterValue("gnm.fingerprint.dropped") - droppedBefore;
        double queueDrops = getCounterValue("gnm.sightings.dropped") - queueDroppedBefore;
        assertEquals(0.0, workerDrops, "Worker drops at neCount=" + neCount);
        assertEquals(0.0, queueDrops, "Queue drops at neCount=" + neCount);

        long onlineAfterBurst =
                QuarkusTransaction.requiringNew()
                        .call(() -> PhysicalDevice.count("status = ?1", DeviceStatus.ONLINE));
        assertEquals(neCount, onlineAfterBurst, "All NEs should be ONLINE after burst");

        // 2. SmartPresence liveness evaluation under 50% silent load
        livenessManager.clearCache();
        Instant silentTime = Instant.now().minusSeconds(90);
        QuarkusTransaction.requiringNew()
                .run(() -> PhysicalDevice.update("lastSeen = ?1", silentTime));
        for (int i = 0; i < neCount / 2; i++) {
            livenessManager.recordActivity(ips.get(i));
        }

        AtomicInteger checks = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    checks.incrementAndGet();
                    return true;
                });

        long evalStartNanos = System.nanoTime();
        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(Duration.ofSeconds(30));
        long evalMs = Duration.ofNanos(System.nanoTime() - evalStartNanos).toMillis();

        assertEquals(neCount / 2, checks.get(), "Expected active checks for half of NEs");
        assertTrue(
                evalMs < 15_000L,
                "evaluatePresence cycle exceeded 15s schedule interval: " + evalMs + "ms");

        Runtime rt = Runtime.getRuntime();
        long heapUsedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long heapMaxMb = rt.maxMemory() / (1024 * 1024);
        int cpus = rt.availableProcessors();
        double throughput = (neCount * 1000.0) / Math.max(1L, burstMs);

        LOG.infof(
                "PROFILE_RESULT neCount=%d cpus=%d heapMaxMb=%d heapUsedMb=%d burstMs=%d throughput=%.1f/s evalMs=%d drops=0",
                neCount, cpus, heapMaxMb, heapUsedMb, burstMs, throughput, evalMs);
    }
}
